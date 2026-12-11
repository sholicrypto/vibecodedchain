//! Leaderless Two-Phase Consistent Broadcast Consensus v0.5 (Milestone 2: FIPS 205 + XMSS Accounts).
//!
//! Cryptographic & Consensus Rules:
//! - Validators sign with NIST FIPS 205 `SLH-DSA-SHAKE-128f` (`SlhPublicKey` / `SlhSignature`).
//! - Accounts (`Continuum`) authenticate via FIPS 205 WOTS+/XMSS trees (`tree_epoch`, monotonic
//!   `leaf_idx > last_finalized_leaf`, last 8 leaves reserved for planned `TreeRollover`,
//!   emergency `ColdRootRecovery` via cold FIPS 205 `SLH-DSA-SHAKE-128f` root).
//! - Bound to `NetworkManifest` (`2q > n`), controlled issuance, unique `note_id`, incremental
//!   order-independent `NoteMerkleTrie`, strictly 1 staged cell per continuum.

use crate::cell::{
    CausalCell, CausalPayload, NoteOutput, QuorumCert, SectorAttestation, verify_antispam,
};
use crate::continuum::HashRatchetContinuum;
use crate::manifest::{ManifestError, MintAuthority, NetworkManifest};
use crate::note_trie::{NoteMerkleTrie, NoteRecord};
use lc_minicrypt::keccak::{Hash256, Hash512};
use lc_minicrypt::slh_dsa::{
    ACCOUNT_ROLLOVER_RESERVE, SlhPublicKey, XmssAccountRoot, slh_verify_pure, xmss_account_verify,
};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct ContinuumTrack {
    pub label: String,
    pub cold_pk: SlhPublicKey,
    pub active_root: XmssAccountRoot,
    pub tree_epoch: u64,
    pub last_finalized_leaf: Option<u32>,
    pub expected_epoch: u64,
    pub latest_cell: Hash512,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LatticeError {
    InvalidManifest(ManifestError),
    WrongNetworkId,
    WrongValidatorSetVersion,
    CellIdMismatch,
    InsufficientAntiSpamWork { required_bits: u32 },
    DuplicateCell,
    UnknownParent(Hash512),
    DuplicatePastConeParent(Hash512),
    EmptyPastConeAfterGenesis,
    PastConeTooLarge,
    UnknownContinuum,
    ContinuumAlreadyExists,
    InvalidEpoch { expected: u64, got: u64 },
    InvalidTreeEpoch { expected: u64, got: u64 },
    InvalidTreeHeight(u8),
    LeafNotMonotonic { last: u32, got: u32 },
    LeafReservedForRollover(u32),
    RolloverRequiresReservedLeaf(u32),
    EquivocationConflict { existing_cell: Hash512 },
    ContinuumAlreadyStaged { existing_cell: Hash512 },
    InvalidAccountXmssSignature,
    InvalidColdSlhSignature,
    UnauthorizedMint,
    SupplyCapExceeded,
    ZeroValueNoteOutput,
    UnknownNoteId,
    InvalidNoteOpening,
    NoteValueConservationViolation,
    TooManyNoteOutputs,
    UnknownSector(u16),
    InvalidSectorAttestation,
    InsufficientQuorumCert { have: usize, need: usize },
}

/// Vibecoded Chain v0.5 Causal DAG Lattice with FIPS 205 Consistent Broadcast & XMSS Accounts.
pub struct CausalLattice {
    pub network_id: Hash256,
    pub validator_set_version: u32,
    pub cells: HashMap<Hash512, CausalCell>,
    pub cell_order: Vec<Hash512>,
    pub quorum_certs: HashMap<Hash512, QuorumCert>,
    pub staged_cells: HashMap<Hash512, CausalCell>,
    pub epoch_locks: HashMap<(Hash512, u64), Hash512>,
    pub continuum_staged: HashMap<Hash512, Hash512>,
    pub frontier_tips: HashSet<Hash512>,
    pub continuums: HashMap<Hash512, ContinuumTrack>,
    pub live_notes: HashMap<Hash512, NoteRecord>,
    note_trie: NoteMerkleTrie,
    pub mint_authority: Option<MintAuthority>,
    pub total_minted_supply: u64,
    pub sector_keys: HashMap<u16, SlhPublicKey>,
    pub attestations: HashMap<Hash512, HashMap<u16, SectorAttestation>>,
    pub finalized_cells: HashSet<Hash512>,
    pub quorum_threshold: usize,
    pub min_antispam_bits: u32,
    pub genesis_antispam_bits: u32,
}

impl CausalLattice {
    pub fn from_manifest(manifest: &NetworkManifest) -> Result<Self, LatticeError> {
        manifest.validate().map_err(LatticeError::InvalidManifest)?;
        let network_id = manifest.network_id();
        let genesis_sum = manifest
            .genesis_supply_sum()
            .map_err(LatticeError::InvalidManifest)?;

        let mut live_notes = HashMap::with_capacity(manifest.genesis_allocations.len());
        let mut note_trie = NoteMerkleTrie::new();
        for (idx, g) in manifest.genesis_allocations.iter().enumerate() {
            let note_id = NoteOutput::derive_genesis_note_id(&network_id, idx as u32);
            let rec = NoteRecord {
                note_id,
                commitment: g.commitment,
                public_value: g.public_value,
            };
            live_notes.insert(note_id, rec);
            note_trie.insert(&rec, true);
        }

        Ok(Self {
            network_id,
            validator_set_version: manifest.validator_set_version,
            cells: HashMap::new(),
            cell_order: Vec::new(),
            quorum_certs: HashMap::new(),
            staged_cells: HashMap::new(),
            epoch_locks: HashMap::new(),
            continuum_staged: HashMap::new(),
            frontier_tips: HashSet::new(),
            continuums: HashMap::new(),
            live_notes,
            note_trie,
            mint_authority: manifest.mint_authority,
            total_minted_supply: genesis_sum,
            sector_keys: manifest.sector_keys_map(),
            attestations: HashMap::new(),
            finalized_cells: HashSet::new(),
            quorum_threshold: manifest.quorum_threshold,
            min_antispam_bits: manifest.min_antispam_bits,
            genesis_antispam_bits: manifest.genesis_antispam_bits,
        })
    }

    pub fn current_frontier(&self) -> Vec<Hash512> {
        let mut tips: Vec<Hash512> = self.frontier_tips.iter().copied().collect();
        tips.sort();
        tips
    }

    pub fn note_state_root(&self) -> Hash256 {
        self.note_trie.root()
    }

    pub fn dry_run_validate(&self, cell: &CausalCell) -> Result<(), LatticeError> {
        if self.cells.contains_key(&cell.cell_id) {
            return Err(LatticeError::DuplicateCell);
        }
        self.validate_cell_rules(cell)
    }

    fn validate_cell_rules(&self, cell: &CausalCell) -> Result<(), LatticeError> {
        if cell.network_id != self.network_id {
            return Err(LatticeError::WrongNetworkId);
        }

        // 1. Canonical 512-bit Cell ID covers every byte except `spam_nonce`
        let sig_digest = cell.signing_digest();
        let expected_id = CausalCell::compute_cell_id(&sig_digest, &cell.account_sig);
        if expected_id != cell.cell_id {
            return Err(LatticeError::CellIdMismatch);
        }

        // 2. Anti-spam SHAKE256 stamp (heavier for ContinuumGenesis)
        let req_bits = match &cell.payload {
            CausalPayload::ContinuumGenesis { .. } => self.genesis_antispam_bits,
            _ => self.min_antispam_bits,
        };
        if !verify_antispam(&cell.cell_id, cell.spam_nonce, req_bits) {
            return Err(LatticeError::InsufficientAntiSpamWork {
                required_bits: req_bits,
            });
        }

        // 3. Causal `past_cone` DAG links (no f64 timestamps; no duplicate parents).
        //    Strictly monotone with respect to concurrent unrelated commits: only `ContinuumGenesis`
        //    (epoch 0) may omit `past_cone`; all epoch > 0 cells must reference finalized history.
        if !matches!(cell.payload, CausalPayload::ContinuumGenesis { .. })
            && cell.past_cone.is_empty()
        {
            return Err(LatticeError::EmptyPastConeAfterGenesis);
        }
        if cell.past_cone.len() > 32 {
            return Err(LatticeError::PastConeTooLarge);
        }
        let mut seen_parents = HashSet::with_capacity(cell.past_cone.len());
        for parent_id in &cell.past_cone {
            if !seen_parents.insert(*parent_id) {
                return Err(LatticeError::DuplicatePastConeParent(*parent_id));
            }
            if !self.cells.contains_key(parent_id) {
                return Err(LatticeError::UnknownParent(*parent_id));
            }
        }

        // 4. Verify Account XMSS / Cold FIPS 205 SLH-DSA signature & payload rules
        match &cell.payload {
            CausalPayload::ContinuumGenesis {
                cold_pk,
                initial_root,
                cold_sig,
                ..
            } => {
                if self.continuums.contains_key(&cell.continuum_id) {
                    return Err(LatticeError::ContinuumAlreadyExists);
                }
                if cell.epoch != 0 {
                    return Err(LatticeError::InvalidEpoch {
                        expected: 0,
                        got: cell.epoch,
                    });
                }
                if cell.tree_epoch != 0 {
                    return Err(LatticeError::InvalidTreeEpoch {
                        expected: 0,
                        got: cell.tree_epoch,
                    });
                }
                if !XmssAccountRoot::is_valid_height(initial_root.height) {
                    return Err(LatticeError::InvalidTreeHeight(initial_root.height));
                }
                if cell.account_sig.leaf_idx != 0 {
                    return Err(LatticeError::InvalidAccountXmssSignature);
                }
                if HashRatchetContinuum::derive_continuum_id(cold_pk) != cell.continuum_id {
                    return Err(LatticeError::InvalidColdSlhSignature);
                }
                let auth_msg = CausalCell::cold_root_message(
                    &self.network_id,
                    &cell.continuum_id,
                    0,
                    0,
                    initial_root,
                );
                if !slh_verify_pure(cold_pk, &auth_msg, b"VC-COLD-V5", cold_sig) {
                    return Err(LatticeError::InvalidColdSlhSignature);
                }
                if !xmss_account_verify(initial_root, 0, &sig_digest.0, &cell.account_sig) {
                    return Err(LatticeError::InvalidAccountXmssSignature);
                }
            }
            CausalPayload::ColdRootRecovery { new_root, cold_sig } => {
                let track = self
                    .continuums
                    .get(&cell.continuum_id)
                    .ok_or(LatticeError::UnknownContinuum)?;
                if cell.epoch != track.expected_epoch {
                    return Err(LatticeError::InvalidEpoch {
                        expected: track.expected_epoch,
                        got: cell.epoch,
                    });
                }
                let target_tree_epoch = track.tree_epoch + 1;
                if cell.tree_epoch != target_tree_epoch {
                    return Err(LatticeError::InvalidTreeEpoch {
                        expected: target_tree_epoch,
                        got: cell.tree_epoch,
                    });
                }
                if !XmssAccountRoot::is_valid_height(new_root.height) {
                    return Err(LatticeError::InvalidTreeHeight(new_root.height));
                }
                if cell.account_sig.leaf_idx != 0 {
                    return Err(LatticeError::InvalidAccountXmssSignature);
                }
                let auth_msg = CausalCell::cold_root_message(
                    &self.network_id,
                    &cell.continuum_id,
                    cell.epoch,
                    target_tree_epoch,
                    new_root,
                );
                if !slh_verify_pure(&track.cold_pk, &auth_msg, b"VC-COLD-V5", cold_sig) {
                    return Err(LatticeError::InvalidColdSlhSignature);
                }
                if !xmss_account_verify(
                    new_root,
                    target_tree_epoch,
                    &sig_digest.0,
                    &cell.account_sig,
                ) {
                    return Err(LatticeError::InvalidAccountXmssSignature);
                }
            }
            payload => {
                let track = self
                    .continuums
                    .get(&cell.continuum_id)
                    .ok_or(LatticeError::UnknownContinuum)?;
                if cell.epoch != track.expected_epoch {
                    return Err(LatticeError::InvalidEpoch {
                        expected: track.expected_epoch,
                        got: cell.epoch,
                    });
                }
                if cell.tree_epoch != track.tree_epoch {
                    return Err(LatticeError::InvalidTreeEpoch {
                        expected: track.tree_epoch,
                        got: cell.tree_epoch,
                    });
                }

                // Strictly monotonic leaf index inside the active XMSS tree!
                let leaf_idx = cell.account_sig.leaf_idx;
                if let Some(last) = track.last_finalized_leaf {
                    if leaf_idx <= last {
                        return Err(LatticeError::LeafNotMonotonic { last, got: leaf_idx });
                    }
                }
                let total_leaves = track.active_root.leaf_count();
                let rollover_start = total_leaves.saturating_sub(ACCOUNT_ROLLOVER_RESERVE);

                if matches!(payload, CausalPayload::TreeRollover { .. }) {
                    if leaf_idx < rollover_start || leaf_idx >= total_leaves {
                        return Err(LatticeError::RolloverRequiresReservedLeaf(leaf_idx));
                    }
                } else if leaf_idx >= rollover_start {
                    return Err(LatticeError::LeafReservedForRollover(leaf_idx));
                }

                if !xmss_account_verify(
                    &track.active_root,
                    track.tree_epoch,
                    &sig_digest.0,
                    &cell.account_sig,
                ) {
                    return Err(LatticeError::InvalidAccountXmssSignature);
                }

                match payload {
                    CausalPayload::CausalSeal { .. } => {}
                    CausalPayload::TreeRollover { new_root } => {
                        if !XmssAccountRoot::is_valid_height(new_root.height) {
                            return Err(LatticeError::InvalidTreeHeight(new_root.height));
                        }
                    }
                    CausalPayload::NoteMint { output } => {
                        let Some(auth) = self.mint_authority else {
                            return Err(LatticeError::UnauthorizedMint);
                        };
                        if cell.continuum_id != auth.continuum_id {
                            return Err(LatticeError::UnauthorizedMint);
                        }
                        if output.public_value == 0 {
                            return Err(LatticeError::ZeroValueNoteOutput);
                        }
                        let new_supply = self
                            .total_minted_supply
                            .checked_add(output.public_value)
                            .ok_or(LatticeError::SupplyCapExceeded)?;
                        if new_supply > auth.max_supply_cap {
                            return Err(LatticeError::SupplyCapExceeded);
                        }
                    }
                    CausalPayload::NoteTransfer {
                        input_note_id,
                        input_value,
                        input_salt,
                        outputs,
                    } => {
                        if outputs.is_empty() || outputs.len() > 16 {
                            return Err(LatticeError::TooManyNoteOutputs);
                        }
                        let rec = self
                            .live_notes
                            .get(input_note_id)
                            .ok_or(LatticeError::UnknownNoteId)?;
                        if rec.public_value != *input_value {
                            return Err(LatticeError::InvalidNoteOpening);
                        }
                        let expected_comm =
                            NoteOutput::create(&cell.continuum_id, *input_value, input_salt);
                        if expected_comm.commitment != rec.commitment {
                            return Err(LatticeError::InvalidNoteOpening);
                        }
                        let mut out_sum = 0u64;
                        for o in outputs {
                            if o.public_value == 0 {
                                return Err(LatticeError::ZeroValueNoteOutput);
                            }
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

    pub fn stage_cell(&mut self, cell: CausalCell) -> Result<Hash512, LatticeError> {
        if self.cells.contains_key(&cell.cell_id) {
            return Err(LatticeError::DuplicateCell);
        }
        if self.staged_cells.contains_key(&cell.cell_id) {
            return Ok(cell.cell_id);
        }

        let lock_key = (cell.continuum_id, cell.epoch);
        if let Some(&existing) = self.epoch_locks.get(&lock_key) {
            if existing != cell.cell_id {
                return Err(LatticeError::EquivocationConflict {
                    existing_cell: existing,
                });
            }
        }
        if let Some(&existing) = self.continuum_staged.get(&cell.continuum_id) {
            if existing != cell.cell_id {
                return Err(LatticeError::ContinuumAlreadyStaged {
                    existing_cell: existing,
                });
            }
        }

        self.validate_cell_rules(&cell)?;

        let id = cell.cell_id;
        self.epoch_locks.insert(lock_key, id);
        self.continuum_staged.insert(cell.continuum_id, id);
        self.staged_cells.insert(id, cell);
        Ok(id)
    }

    fn verify_attestation_for_cell(
        &self,
        cell: &CausalCell,
        att: &SectorAttestation,
    ) -> Result<(), LatticeError> {
        let hdr = &att.batch.header;
        if hdr.network_id != self.network_id {
            return Err(LatticeError::WrongNetworkId);
        }
        if hdr.validator_set_version != self.validator_set_version {
            return Err(LatticeError::WrongValidatorSetVersion);
        }
        if att.cell_id != cell.cell_id {
            return Err(LatticeError::InvalidSectorAttestation);
        }
        if !att.verify_merkle_inclusion() {
            return Err(LatticeError::InvalidSectorAttestation);
        }
        let sector_pk = self
            .sector_keys
            .get(&hdr.validator_id)
            .ok_or(LatticeError::UnknownSector(hdr.validator_id))?;

        let msg = hdr.signing_message();
        if !slh_verify_pure(sector_pk, &msg, b"VC-BATCH-V5", &att.batch.slh_sig) {
            return Err(LatticeError::InvalidSectorAttestation);
        }
        Ok(())
    }

    fn commit_finalized_cell(&mut self, cell: CausalCell, cert: QuorumCert) {
        let id = cell.cell_id;
        let slot_key = (cell.continuum_id, cell.epoch);
        self.epoch_locks.remove(&slot_key);
        if self.continuum_staged.get(&cell.continuum_id) == Some(&id) {
            self.continuum_staged.remove(&cell.continuum_id);
        }
        self.staged_cells.remove(&id);
        self.attestations.remove(&id);

        match &cell.payload {
            CausalPayload::ContinuumGenesis {
                label,
                cold_pk,
                initial_root,
                ..
            } => {
                self.continuums.insert(
                    cell.continuum_id,
                    ContinuumTrack {
                        label: label.clone(),
                        cold_pk: *cold_pk,
                        active_root: *initial_root,
                        tree_epoch: 0,
                        last_finalized_leaf: Some(0),
                        expected_epoch: 1,
                        latest_cell: id,
                    },
                );
            }
            CausalPayload::TreeRollover { new_root } => {
                let t = self.continuums.get_mut(&cell.continuum_id).unwrap();
                t.active_root = *new_root;
                t.tree_epoch += 1;
                t.last_finalized_leaf = None;
                t.expected_epoch += 1;
                t.latest_cell = id;
            }
            CausalPayload::ColdRootRecovery { new_root, .. } => {
                let t = self.continuums.get_mut(&cell.continuum_id).unwrap();
                t.active_root = *new_root;
                t.tree_epoch += 1;
                t.last_finalized_leaf = Some(0);
                t.expected_epoch += 1;
                t.latest_cell = id;
            }
            payload => {
                match payload {
                    CausalPayload::NoteMint { output } => {
                        let note_id = NoteOutput::derive_note_id(&id, 0);
                        let rec = NoteRecord {
                            note_id,
                            commitment: output.commitment,
                            public_value: output.public_value,
                        };
                        let is_new = self.live_notes.insert(note_id, rec).is_none();
                        self.note_trie.insert(&rec, is_new);
                        self.total_minted_supply += output.public_value;
                    }
                    CausalPayload::NoteTransfer {
                        input_note_id,
                        outputs,
                        ..
                    } => {
                        let existed = self.live_notes.remove(input_note_id).is_some();
                        self.note_trie.remove(input_note_id, existed);
                        for (idx, o) in outputs.iter().enumerate() {
                            let note_id = NoteOutput::derive_note_id(&id, idx as u32);
                            let rec = NoteRecord {
                                note_id,
                                commitment: o.commitment,
                                public_value: o.public_value,
                            };
                            let is_new = self.live_notes.insert(note_id, rec).is_none();
                            self.note_trie.insert(&rec, is_new);
                        }
                    }
                    CausalPayload::CausalSeal { .. } => {}
                    _ => unreachable!(),
                }
                let t = self.continuums.get_mut(&cell.continuum_id).unwrap();
                t.last_finalized_leaf = Some(cell.account_sig.leaf_idx);
                t.expected_epoch += 1;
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

    pub fn record_attestation(
        &mut self,
        att: &SectorAttestation,
    ) -> Result<Option<QuorumCert>, LatticeError> {
        if self.finalized_cells.contains(&att.cell_id) {
            return Ok(self.quorum_certs.get(&att.cell_id).cloned());
        }
        let cell = self
            .staged_cells
            .get(&att.cell_id)
            .ok_or(LatticeError::UnknownParent(att.cell_id))?
            .clone();

        self.verify_attestation_for_cell(&cell, att)?;

        let count = {
            let entry = self.attestations.entry(att.cell_id).or_default();
            entry.insert(att.sector_id(), att.clone());
            entry.len()
        };

        if count >= self.quorum_threshold {
            self.validate_cell_rules(&cell)?;
            let mut atts: Vec<SectorAttestation> = self
                .attestations
                .get(&att.cell_id)
                .unwrap()
                .values()
                .cloned()
                .collect();
            atts.sort_by_key(|a| a.sector_id());
            let cert = QuorumCert {
                cell_id: att.cell_id,
                attestations: atts,
            };
            let committed = self.staged_cells.remove(&att.cell_id).unwrap();
            self.commit_finalized_cell(committed, cert.clone());
            return Ok(Some(cert));
        }

        Ok(None)
    }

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
            if !seen_sectors.insert(att.sector_id()) {
                continue;
            }
            self.verify_attestation_for_cell(&cell, att)?;
        }
        if seen_sectors.len() < self.quorum_threshold {
            return Err(LatticeError::InsufficientQuorumCert {
                have: seen_sectors.len(),
                need: self.quorum_threshold,
            });
        }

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
    use crate::continuum::{AccountError, HashRatchetContinuum};
    use crate::manifest::{MintAuthority, NetworkManifest, ValidatorEntry};
    use lc_minicrypt::entropy::ShakeRng;
    use lc_minicrypt::keccak::{Hash256, sha3_512};
    use lc_minicrypt::slh_dsa::{N, SlhSecretKey};

    struct TestNet {
        manifest: NetworkManifest,
        sks: Vec<SlhSecretKey>,
        lattice: CausalLattice,
    }

    impl TestNet {
        fn new(
            rng: &mut ShakeRng,
            genesis_allocations: Vec<NoteOutput>,
            mint_authority: Option<MintAuthority>,
        ) -> Self {
            let mut sks = Vec::new();
            let mut vals = Vec::new();
            for i in 0..5u16 {
                let sk = SlhSecretKey::generate(rng);
                vals.push(ValidatorEntry {
                    sector_id: i,
                    name: format!("Val-{i}"),
                    pk: sk.public_key(),
                    public_addr: format!("127.0.0.1:{}", 9100 + i),
                    dark_addr: format!("127.0.0.1:{}", 9200 + i),
                });
                sks.push(sk);
            }
            let mut manifest =
                NetworkManifest::new(vals, 4, genesis_allocations, mint_authority).unwrap();
            manifest.min_antispam_bits = 6;
            manifest.genesis_antispam_bits = 8;
            let lattice = CausalLattice::from_manifest(&manifest).unwrap();
            Self {
                manifest,
                sks,
                lattice,
            }
        }

        fn build_normal_cell(
            &self,
            c: &mut HashRatchetContinuum,
            payload: CausalPayload,
        ) -> CausalCell {
            let leaf = c.reserve_normal_leaf().unwrap();
            self.sign_with_leaf(c, leaf, payload)
        }

        fn sign_with_leaf(
            &self,
            c: &HashRatchetContinuum,
            leaf_idx: u32,
            payload: CausalPayload,
        ) -> CausalCell {
            let past = self.lattice.current_frontier();
            let nid = self.lattice.network_id;
            let pd = payload.digest();
            let bits = match &payload {
                CausalPayload::ContinuumGenesis { .. } => self.manifest.genesis_antispam_bits,
                _ => self.manifest.min_antispam_bits,
            };
            let dig = CausalCell::compute_signing_digest(
                &nid,
                &past,
                &c.continuum_id,
                c.epoch,
                c.tree_epoch,
                leaf_idx,
                &pd,
            );
            let sig = c.sign_reserved_leaf(leaf_idx, &dig);
            let mut cell = CausalCell {
                network_id: nid,
                cell_id: CausalCell::compute_cell_id(&dig, &sig),
                past_cone: past,
                continuum_id: c.continuum_id,
                epoch: c.epoch,
                tree_epoch: c.tree_epoch,
                payload,
                account_sig: sig,
                spam_nonce: 0,
            };
            cell.stamp_antispam(bits);
            cell
        }

        fn sign_personal_batch(
            &self,
            validator_idx: usize,
            batch_seq: u64,
            cell_ids: &[Hash512],
            rng: &mut ShakeRng,
        ) -> Vec<crate::cell::BatchInclusionProof> {
            let (merkle_root, paths) = crate::cell::build_personal_batch_merkle(cell_ids);
            let header = crate::cell::ValidatorBatchHeader {
                network_id: self.lattice.network_id,
                validator_set_version: self.lattice.validator_set_version,
                validator_id: validator_idx as u16,
                batch_seq,
                merkle_root,
                count: cell_ids.len() as u32,
                attested_unix_ms: 1_700_000_000_000 + batch_seq,
                info_note_state_root: self.lattice.note_state_root(),
            };
            let msg = header.signing_message();
            let addrnd = rng.random_array::<N>();
            let batch = crate::cell::ValidatorBatchSig {
                header,
                slh_sig: self.sks[validator_idx].sign_pure(&msg, b"VC-BATCH-V5", Some(addrnd)),
            };
            cell_ids
                .iter()
                .enumerate()
                .map(|(i, &cid)| crate::cell::BatchInclusionProof {
                    cell_id: cid,
                    leaf_index: i as u32,
                    merkle_siblings: paths[i].clone(),
                    batch: batch.clone(),
                })
                .collect()
        }

        fn finalize(
            &mut self,
            cell: CausalCell,
            rng: &mut ShakeRng,
        ) -> Result<Hash512, LatticeError> {
            let cid = self.lattice.stage_cell(cell.clone())?;
            let bseq = self.lattice.cells.len() as u64 + 1;
            for i in 0..self.sks.len() {
                let proofs = self.sign_personal_batch(i, bseq, &[cid], rng);
                if self.lattice.record_attestation(&proofs[0])?.is_some() {
                    break;
                }
            }
            assert!(self.lattice.is_finalized(&cid));
            Ok(cid)
        }

        fn register(&mut self, c: &mut HashRatchetContinuum, rng: &mut ShakeRng) -> Hash512 {
            let leaf = c.reserve_normal_leaf().unwrap();
            assert_eq!(leaf, 0);
            let auth = CausalCell::cold_root_message(
                &self.lattice.network_id,
                &c.continuum_id,
                0,
                0,
                &c.active_root,
            );
            let sig = c.sign_cold_root(&auth, rng);
            let cell = self.sign_with_leaf(
                c,
                0,
                CausalPayload::ContinuumGenesis {
                    label: c.label.clone(),
                    cold_pk: c.cold_pk(),
                    initial_root: c.active_root,
                    cold_sig: sig,
                },
            );
            let id = self.finalize(cell, rng).unwrap();
            c.mark_epoch_finalized();
            id
        }
    }

    #[test]
    fn m2_xmss_account_monotonic_leaf_rejected_cell_recovery_and_tree_rollover() {
        let mut rng = ShakeRng::from_seed(b"m2-xmss-account-tests");
        // Small h=5 tree (32 leaves: 0..23 normal, 24..31 reserved for TreeRollover!)
        let mut alice = HashRatchetContinuum::create_with_height("Alice-XMSS", 5, &mut rng);
        let mut net = TestNet::new(&mut rng, Vec::new(), None);
        net.register(&mut alice, &mut rng);

        // 1. A rejected cell (e.g. unauthorized mint) spends 1 leaf (leaf=1), NOT the continuum!
        let cid_a = alice.continuum_id;
        let bad_mint = net.build_normal_cell(
            &mut alice,
            CausalPayload::NoteMint {
                output: NoteOutput::create(&cid_a, 100, &[1u8; 32]),
            },
        );
        assert_eq!(
            net.lattice.stage_cell(bad_mint),
            Err(LatticeError::UnauthorizedMint)
        );
        // Continuum epoch stays 1; next valid tx uses leaf=2 (> last_finalized=0) and SUCCEEDS!
        let good_seal = net.build_normal_cell(
            &mut alice,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"survives rejected leaf")),
                context_tag: Hash256::ZERO,
            },
        );
        assert_eq!(good_seal.account_sig.leaf_idx, 2);
        net.finalize(good_seal, &mut rng).unwrap();
        alice.mark_epoch_finalized();
        assert_eq!(net.lattice.continuums[&cid_a].last_finalized_leaf, Some(2));

        // 2. Non-monotonic leaf (trying leaf=1 after leaf=2 finalized) MUST FAIL!
        let stale_leaf = net.sign_with_leaf(
            &alice,
            1,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"backwards leaf")),
                context_tag: Hash256::ZERO,
            },
        );
        assert_eq!(
            net.lattice.stage_cell(stale_leaf),
            Err(LatticeError::LeafNotMonotonic { last: 2, got: 1 })
        );

        // 3. Normal payload trying to use reserved rollover leaf (24) MUST FAIL!
        let illegal_reserved = net.sign_with_leaf(
            &alice,
            24,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"steal rollover leaf")),
                context_tag: Hash256::ZERO,
            },
        );
        assert_eq!(
            net.lattice.stage_cell(illegal_reserved),
            Err(LatticeError::LeafReservedForRollover(24))
        );

        // 4. TreeRollover using non-reserved leaf (3) MUST FAIL!
        let prep = alice.prepare_next_tree(5, &mut rng).unwrap();
        let bad_rollover = net.sign_with_leaf(
            &alice,
            3,
            CausalPayload::TreeRollover {
                new_root: prep.new_root,
            },
        );
        assert_eq!(
            net.lattice.stage_cell(bad_rollover),
            Err(LatticeError::RolloverRequiresReservedLeaf(3))
        );

        // 5. Planned TreeRollover using reserved leaf (24) SUCCEEDS without cold SLH-DSA key!
        let cold_chunks = alice.extract_cold_root_chunks_and_wipe().unwrap();
        assert!(!alice.has_hot_cold_root());
        let roll_leaf = alice.reserve_rollover_leaf().unwrap();
        assert_eq!(roll_leaf, 24);
        let good_rollover = net.sign_with_leaf(
            &alice,
            roll_leaf,
            CausalPayload::TreeRollover {
                new_root: prep.new_root,
            },
        );
        net.finalize(good_rollover, &mut rng).unwrap();
        let old_tree_cell = net.sign_with_leaf(
            &alice,
            25,
            CausalPayload::TreeRollover {
                new_root: prep.new_root,
            },
        );
        alice.install_new_tree(prep, 0);
        assert_eq!(alice.tree_epoch, 1);

        // Cell signed under OLD tree_epoch=0 MUST BE REJECTED!
        assert!(matches!(
            net.lattice.stage_cell(old_tree_cell),
            Err(LatticeError::InvalidEpoch { .. } | LatticeError::InvalidTreeEpoch { .. })
        ));

        // 6. Normal cell on new tree_epoch=1 works seamlessly!
        let post_roll = net.build_normal_cell(
            &mut alice,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"post-rollover")),
                context_tag: Hash256::ZERO,
            },
        );
        assert_eq!(post_roll.tree_epoch, 1);
        assert_eq!(post_roll.account_sig.leaf_idx, 0);
        net.finalize(post_roll, &mut rng).unwrap();
        alice.mark_epoch_finalized();

        // 7. Emergency ColdRootRecovery: reconstruct cold SLH-DSA-SHAKE-128f from chunks -> tree_epoch=2!
        let recovered_cold_sk =
            HashRatchetContinuum::reconstruct_cold_sk_from_chunks(&cold_chunks, alice.cold_pk().pk_seed)
                .unwrap();
        assert_eq!(recovered_cold_sk.public_key(), alice.cold_pk());
        let rec_prep = alice.prepare_next_tree(5, &mut rng).unwrap();
        let auth_msg = CausalCell::cold_root_message(
            &net.lattice.network_id,
            &alice.continuum_id,
            alice.epoch,
            rec_prep.new_tree_epoch,
            &rec_prep.new_root,
        );
        let cold_sig = recovered_cold_sk.sign_pure(&auth_msg, b"VC-COLD-V5", Some(rng.random_array::<N>()));
        let rec_payload = CausalPayload::ColdRootRecovery {
            new_root: rec_prep.new_root,
            cold_sig,
        };
        let past = net.lattice.current_frontier();
        let rec_dig = CausalCell::compute_signing_digest(
            &net.lattice.network_id,
            &past,
            &alice.continuum_id,
            alice.epoch,
            rec_prep.new_tree_epoch,
            0,
            &rec_payload.digest(),
        );
        let rec_sig = HashRatchetContinuum::sign_recovery_leaf0(&rec_prep, &rec_dig);
        let mut rec_cell = CausalCell {
            network_id: net.lattice.network_id,
            cell_id: CausalCell::compute_cell_id(&rec_dig, &rec_sig),
            past_cone: past,
            continuum_id: alice.continuum_id,
            epoch: alice.epoch,
            tree_epoch: rec_prep.new_tree_epoch,
            payload: rec_payload,
            account_sig: rec_sig,
            spam_nonce: 0,
        };
        rec_cell.stamp_antispam(net.manifest.min_antispam_bits);
        net.finalize(rec_cell, &mut rng).unwrap();
        alice.install_new_tree(rec_prep, 1);
        assert_eq!(alice.tree_epoch, 2);
        assert_eq!(net.lattice.continuums[&cid_a].tree_epoch, 2);
        assert_eq!(net.lattice.continuums[&cid_a].last_finalized_leaf, Some(0));

        // Exhaust normal leaves check
        let mut tiny = HashRatchetContinuum::create_with_height("Tiny", 5, &mut rng);
        for _ in 0..24 {
            tiny.reserve_normal_leaf().unwrap();
        }
        assert_eq!(
            tiny.reserve_normal_leaf(),
            Err(AccountError::NormalLeavesExhaustedNeedRollover)
        );
    }

    #[test]
    fn m1_l1_l2_k1_manifest_and_notes_still_enforced_with_fips205_and_xmss() {
        let mut rng = ShakeRng::from_seed(b"m2-l1-l2-k1-v5");
        let mut treasury = HashRatchetContinuum::create_with_height("Treasury", 5, &mut rng);
        let mut victim = HashRatchetContinuum::create_with_height("Victim", 5, &mut rng);
        let mut attacker = HashRatchetContinuum::create_with_height("Attacker", 5, &mut rng);

        let v_salt = rng.random_array::<32>();
        let a_salt = rng.random_array::<32>();
        let v_gen = NoteOutput::create(&victim.continuum_id, 1000, &v_salt);
        let a_gen = NoteOutput::create(&attacker.continuum_id, 100, &a_salt);

        let mut net = TestNet::new(
            &mut rng,
            vec![v_gen, a_gen],
            Some(MintAuthority {
                continuum_id: treasury.continuum_id,
                max_supply_cap: 1500,
            }),
        );
        let v_nid = NoteOutput::derive_genesis_note_id(&net.lattice.network_id, 0);
        let a_nid = NoteOutput::derive_genesis_note_id(&net.lattice.network_id, 1);
        net.register(&mut treasury, &mut rng);
        net.register(&mut victim, &mut rng);
        net.register(&mut attacker, &mut rng);

        // Unauthorized mint rejected
        let a_cid = attacker.continuum_id;
        let bad_mint = net.build_normal_cell(
            &mut attacker,
            CausalPayload::NoteMint {
                output: NoteOutput::create(&a_cid, 10, &[2u8; 32]),
            },
        );
        assert_eq!(net.lattice.stage_cell(bad_mint), Err(LatticeError::UnauthorizedMint));

        // Attacker copies victim's commitment with value=1 -> gets distinct note_id, victim untouched!
        let copy_cell = net.build_normal_cell(
            &mut attacker,
            CausalPayload::NoteTransfer {
                input_note_id: a_nid,
                input_value: 100,
                input_salt: a_salt,
                outputs: vec![
                    NoteOutput {
                        commitment: v_gen.commitment,
                        public_value: 1,
                    },
                    NoteOutput::create(&a_cid, 99, &[3u8; 32]),
                ],
            },
        );
        net.finalize(copy_cell, &mut rng).unwrap();
        attacker.mark_epoch_finalized();

        // Victim still spends their 1000 note cleanly!
        let v_cid = victim.continuum_id;
        let v_spend = net.build_normal_cell(
            &mut victim,
            CausalPayload::NoteTransfer {
                input_note_id: v_nid,
                input_value: 1000,
                input_salt: v_salt,
                outputs: vec![NoteOutput::create(&v_cid, 1000, &[4u8; 32])],
            },
        );
        net.finalize(v_spend, &mut rng).unwrap();
        victim.mark_epoch_finalized();
        assert!(!net.lattice.live_notes.contains_key(&v_nid));

        // K1: Mutating any byte in payload/auth_path with same cell_id -> CellIdMismatch
        let mut tampered = net.build_normal_cell(
            &mut victim,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"k1")),
                context_tag: Hash256::ZERO,
            },
        );
        tampered.account_sig.auth_path[0][0] ^= 1;
        assert_eq!(net.lattice.stage_cell(tampered), Err(LatticeError::CellIdMismatch));
    }

    /// Milestone 5 Personal Validator Batches:
    /// Heterogeneous personal validator batches (different contents & sizes per validator, 1 SLH-DSA
    /// signature per batch) finalize a cell once included in `q` distinct validators' batches — zero
    /// cross-batch coordination needed! Tampered Merkle siblings/indices are rejected.
    #[test]
    fn m5_personal_batches_heterogeneous_quorum_and_forgery_reject() {
        let mut rng = ShakeRng::from_seed(b"m5-personal-batches");
        let mut a = HashRatchetContinuum::create_with_height("A", 5, &mut rng);
        let mut b = HashRatchetContinuum::create_with_height("B", 5, &mut rng);
        let mut c = HashRatchetContinuum::create_with_height("C", 5, &mut rng);
        let mut net = TestNet::new(&mut rng, Vec::new(), None);
        net.register(&mut a, &mut rng);
        net.register(&mut b, &mut rng);
        net.register(&mut c, &mut rng);

        let cell_a = net.build_normal_cell(
            &mut a,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"batch-A")),
                context_tag: Hash256::ZERO,
            },
        );
        let cell_b = net.build_normal_cell(
            &mut b,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"batch-B")),
                context_tag: Hash256::ZERO,
            },
        );
        let cell_c = net.build_normal_cell(
            &mut c,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"batch-C")),
                context_tag: Hash256::ZERO,
            },
        );

        let id_a = net.lattice.stage_cell(cell_a).unwrap();
        let id_b = net.lattice.stage_cell(cell_b).unwrap();
        let id_c = net.lattice.stage_cell(cell_c).unwrap();

        // 4 validators sign 4 COMPLETELY DIFFERENT personal batches (each 1 FIPS 205 sig!):
        // V0: [A, B] (size 2) | V1: [B] (size 1) | V2: [C, A, B] (size 3) | V3: [B, C] (size 2)
        let p0 = net.sign_personal_batch(0, 10, &[id_a, id_b], &mut rng);
        let p1 = net.sign_personal_batch(1, 10, &[id_b], &mut rng);
        let p2 = net.sign_personal_batch(2, 10, &[id_c, id_a, id_b], &mut rng);
        let p3 = net.sign_personal_batch(3, 10, &[id_b, id_c], &mut rng);

        // Tampered sibling hash or wrong leaf_index MUST BE REJECTED!
        let mut forged_sib = p2[2].clone();
        forged_sib.merkle_siblings[0].0[0] ^= 0x01;
        assert_eq!(
            net.lattice.record_attestation(&forged_sib),
            Err(LatticeError::InvalidSectorAttestation)
        );
        let mut forged_idx = p0[1].clone();
        forged_idx.leaf_index = 0;
        assert_eq!(
            net.lattice.record_attestation(&forged_idx),
            Err(LatticeError::InvalidSectorAttestation)
        );

        // Deliver valid personal batch inclusion proofs across all 4 validators
        for proof in p0.iter().chain(p1.iter()).chain(p2.iter()).chain(p3.iter()) {
            net.lattice.record_attestation(proof).unwrap();
        }

        // B was in 4/5 distinct personal batches -> FINALIZED!
        // A and C were only in 2/5 batches -> STILL STAGED (not finalized)!
        assert!(net.lattice.is_finalized(&id_b));
        assert!(!net.lattice.is_finalized(&id_a));
        assert!(!net.lattice.is_finalized(&id_c));
        assert_eq!(net.lattice.quorum_certs[&id_b].attestations.len(), 4);
    }
}
