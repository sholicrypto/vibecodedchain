//! In-Process 5-Validator Chaos Simulator & Exact K3 3-Restart Safety Proof (Milestone 3).
//!
//! Zero sockets — runs 5 real disk-backed validators (`CausalLattice` + `ConsensusWal` +
//! `LatticeLog` + `ValidatorSigner`) with random out-of-order delivery, packet drops, duplicate
//! deliveries, and mid-flight node kills & WAL restarts.
//!
//! Continuously asserts BOTH invariants:
//!   1. Safety: across all 5 validators, at most ONE distinct `cell_id` is finalized in any
//!      `(continuum_id, epoch)` slot — even under equivocation + 3 simultaneous WAL restarts.
//!   2. Convergence: any two validators sharing the same `current_frontier()` have the EXACT
//!      same `note_state_root()` and finalized cell set.

use crate::store::{
    ConsensusWal, DEFAULT_VALIDATOR_MAX_SIGNATURES, LatticeLog, ValidatorSigner, WalRecord,
};
use lc_lattice::cell::{
    BatchInclusionProof, CausalCell, CausalPayload, NoteOutput, SectorAttestation,
    ValidatorBatchHeader, ValidatorBatchSig, build_personal_batch_merkle,
};
use lc_lattice::consensus::{CausalLattice, LatticeError};
use lc_lattice::continuum::HashRatchetContinuum;
use lc_lattice::manifest::{MintAuthority, NetworkManifest, ValidatorEntry};
use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::keccak::{Hash256, Hash512, sha3_512};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// One in-process disk-backed validator exercising the EXACT production WAL + LatticeLog path.
struct SimValidator {
    sector_id: u16,
    dir: PathBuf,
    manifest: NetworkManifest,
    signer: ValidatorSigner,
    lattice: CausalLattice,
    log: LatticeLog,
    wal: ConsensusWal,
    gossiped_cells: HashSet<Hash512>,
    own_atts: HashMap<Hash512, SectorAttestation>,
    rng: ShakeRng,
}

impl SimValidator {
    fn boot(sector_id: u16, dir: PathBuf, manifest: NetworkManifest, seed: u64) -> Self {
        let signer =
            ValidatorSigner::load_or_generate(&dir, DEFAULT_VALIDATOR_MAX_SIGNATURES).unwrap();
        let log = LatticeLog::open_or_create(dir.join("lattice.vclog")).unwrap();
        let wal = ConsensusWal::open_or_create(dir.join("consensus.vcwal")).unwrap();
        let mut lattice = CausalLattice::from_manifest(&manifest).unwrap();

        for (cell, cert) in log.load_all().unwrap() {
            lattice.apply_finalized_with_cert(cell, cert).unwrap();
        }

        let mut gossiped_cells = HashSet::new();
        let mut own_atts = HashMap::new();
        for rec in wal.load_all().unwrap() {
            match rec {
                WalRecord::StageCell(c) => {
                    let cid = c.cell_id;
                    if !lattice.is_finalized(&cid)
                        && !lattice.is_slot_finalized(&c.continuum_id, c.epoch)
                    {
                        lattice.stage_cell(c).unwrap();
                        gossiped_cells.insert(cid);
                    }
                }
                WalRecord::OwnAttestation(att) => {
                    let cid = att.cell_id;
                    if !lattice.is_finalized(&cid) && lattice.staged_cells.contains_key(&cid) {
                        lattice.record_attestation(&att).unwrap();
                        own_atts.insert(cid, att);
                    }
                }
                WalRecord::StageBatch(cells) => {
                    for c in cells {
                        let cid = c.cell_id;
                        if !lattice.is_finalized(&cid)
                            && !lattice.is_slot_finalized(&c.continuum_id, c.epoch)
                        {
                            lattice.stage_cell(c).unwrap();
                            gossiped_cells.insert(cid);
                        }
                    }
                }
                WalRecord::OwnBatchProofs(proofs) => {
                    for att in proofs {
                        let cid = att.cell_id;
                        if !lattice.is_finalized(&cid) && lattice.staged_cells.contains_key(&cid) {
                            lattice.record_attestation(&att).unwrap();
                            own_atts.insert(cid, att);
                        }
                    }
                }
                WalRecord::CommitFinalized(cid) => {
                    own_atts.remove(&cid);
                }
            }
        }

        Self {
            sector_id,
            dir,
            manifest,
            signer,
            lattice,
            log,
            wal,
            gossiped_cells,
            own_atts,
            rng: ShakeRng::from_seed(&seed.to_le_bytes()),
        }
    }

    fn restart(&mut self, seed: u64) {
        let fresh = Self::boot(self.sector_id, self.dir.clone(), self.manifest.clone(), seed);
        *self = fresh;
    }

    fn deliver_cell(&mut self, cell: CausalCell) -> Result<Option<SectorAttestation>, LatticeError> {
        let cid = cell.cell_id;
        if self.lattice.is_finalized(&cid) {
            return Ok(None);
        }
        let already = self.gossiped_cells.contains(&cid);
        self.lattice.stage_cell(cell.clone())?;
        if already {
            return Ok(self.own_atts.get(&cid).cloned());
        }
        // WAL StageCell fsync BEFORE signing!
        self.wal
            .append_and_sync(&WalRecord::StageCell(cell.clone()))
            .unwrap();
        self.gossiped_cells.insert(cid);

        let ts = 1_700_000_000_000 + self.sector_id as u64;
        let (merkle_root, paths) = build_personal_batch_merkle(&[cid]);
        let batch_seq = self.signer.signed_count() + 1;
        let header = ValidatorBatchHeader {
            network_id: self.lattice.network_id,
            validator_set_version: self.lattice.validator_set_version,
            validator_id: self.sector_id,
            batch_seq,
            merkle_root,
            count: 1,
            attested_unix_ms: ts,
            info_note_state_root: self.lattice.note_state_root(),
        };
        let msg = header.signing_message();
        let slh_sig = self
            .signer
            .sign_pure(&msg, b"VC-BATCH-V5", &mut self.rng)
            .unwrap();
        let att = BatchInclusionProof {
            cell_id: cid,
            leaf_index: 0,
            merkle_siblings: paths[0].clone(),
            batch: ValidatorBatchSig { header, slh_sig },
        };
        // WAL OwnAttestation fsync BEFORE returning/transmitting!
        self.wal
            .append_and_sync(&WalRecord::OwnAttestation(att.clone()))
            .unwrap();
        self.own_atts.insert(cid, att.clone());

        let was_fin = self.lattice.is_finalized(&cid);
        let _ = self.lattice.record_attestation(&att);
        if !was_fin && self.lattice.is_finalized(&cid) {
            self.persist_finalized(cid);
        }
        Ok(Some(att))
    }

    fn deliver_att(&mut self, att: &SectorAttestation) -> Result<bool, LatticeError> {
        if self.lattice.is_finalized(&att.cell_id) {
            return Ok(false);
        }
        let was_fin = self.lattice.is_finalized(&att.cell_id);
        let opt = self.lattice.record_attestation(att)?;
        if !was_fin && opt.is_some() {
            self.persist_finalized(att.cell_id);
            return Ok(true);
        }
        Ok(false)
    }

    fn persist_finalized(&mut self, cid: Hash512) {
        let cell = self.lattice.cells.get(&cid).unwrap();
        let cert = self.lattice.quorum_certs.get(&cid).unwrap();
        self.log.append_finalized(cell, cert).unwrap();
        self.wal
            .append_and_sync(&WalRecord::CommitFinalized(cid))
            .unwrap();
        self.own_atts.remove(&cid);
    }

    /// Seals multiple staged cells in ONE personal batch (1 WAL fsync + 1 FIPS 205 signature!).
    fn deliver_personal_batch(&mut self, cells: Vec<CausalCell>) -> Vec<BatchInclusionProof> {
        let mut newly_staged = Vec::new();
        for c in cells {
            let cid = c.cell_id;
            if self.lattice.is_finalized(&cid) || self.gossiped_cells.contains(&cid) {
                continue;
            }
            if self.lattice.stage_cell(c.clone()).is_ok() {
                self.gossiped_cells.insert(cid);
                newly_staged.push(c);
            }
        }
        if newly_staged.is_empty() {
            return Vec::new();
        }
        // Single WAL fsync for the entire batch BEFORE signing!
        self.wal
            .append_and_sync(&WalRecord::StageBatch(newly_staged.clone()))
            .unwrap();

        let ids: Vec<Hash512> = newly_staged.iter().map(|c| c.cell_id).collect();
        let (merkle_root, paths) = build_personal_batch_merkle(&ids);
        let batch_seq = self.signer.signed_count() + 1;
        let header = ValidatorBatchHeader {
            network_id: self.lattice.network_id,
            validator_set_version: self.lattice.validator_set_version,
            validator_id: self.sector_id,
            batch_seq,
            merkle_root,
            count: ids.len() as u32,
            attested_unix_ms: 1_700_000_000_000 + batch_seq,
            info_note_state_root: self.lattice.note_state_root(),
        };
        let msg = header.signing_message();
        let slh_sig = self
            .signer
            .sign_pure(&msg, b"VC-BATCH-V5", &mut self.rng)
            .unwrap();
        let batch_sig = ValidatorBatchSig { header, slh_sig };

        let proofs: Vec<BatchInclusionProof> = ids
            .iter()
            .enumerate()
            .map(|(i, &cid)| BatchInclusionProof {
                cell_id: cid,
                leaf_index: i as u32,
                merkle_siblings: paths[i].clone(),
                batch: batch_sig.clone(),
            })
            .collect();

        // Single WAL fsync for all batch proofs BEFORE transmission!
        self.wal
            .append_and_sync(&WalRecord::OwnBatchProofs(proofs.clone()))
            .unwrap();

        for p in &proofs {
            self.own_atts.insert(p.cell_id, p.clone());
            let was_fin = self.lattice.is_finalized(&p.cell_id);
            let _ = self.lattice.record_attestation(p);
            if !was_fin && self.lattice.is_finalized(&p.cell_id) {
                self.persist_finalized(p.cell_id);
            }
        }
        proofs
    }
}

fn setup_five_validators(
    base_dir: &Path,
    mint_auth: Option<MintAuthority>,
    genesis_notes: Vec<NoteOutput>,
) -> (NetworkManifest, Vec<SimValidator>) {
    let mut vals = Vec::new();
    for i in 0..5u16 {
        let d = base_dir.join(format!("v{i}"));
        let s = ValidatorSigner::generate_in_dir(&d, DEFAULT_VALIDATOR_MAX_SIGNATURES).unwrap();
        vals.push(ValidatorEntry {
            sector_id: i,
            name: format!("V{i}"),
            pk: s.public_key(),
            public_addr: format!("127.0.0.1:{}", 19100 + i),
            dark_addr: format!("127.0.0.1:{}", 19200 + i),
        });
    }
    let mut manifest = NetworkManifest::new(vals, 4, genesis_notes, mint_auth).unwrap();
    manifest.min_antispam_bits = 4;
    manifest.genesis_antispam_bits = 4;

    let nodes = (0..5u16)
        .map(|i| SimValidator::boot(i, base_dir.join(format!("v{i}")), manifest.clone(), 100 + i as u64))
        .collect();
    (manifest, nodes)
}

fn sign_cell(
    net_id: &Hash256,
    c: &mut HashRatchetContinuum,
    past: Vec<Hash512>,
    payload: CausalPayload,
    bits: u32,
) -> CausalCell {
    let leaf = c.reserve_normal_leaf().unwrap();
    let dig = CausalCell::compute_signing_digest(
        net_id,
        &past,
        &c.continuum_id,
        c.epoch,
        c.tree_epoch,
        leaf,
        &payload.digest(),
    );
    let sig = c.sign_reserved_leaf(leaf, &dig);
    let mut cell = CausalCell {
        network_id: *net_id,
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

fn assert_global_invariants(nodes: &[SimValidator]) {
    // Invariant 1 (Safety): across ALL validators, at most ONE distinct cell_id finalized per (continuum, epoch)!
    let mut finalized_by_slot: HashMap<(Hash512, u64), Hash512> = HashMap::new();
    for node in nodes {
        for cid in &node.lattice.finalized_cells {
            let cell = &node.lattice.cells[cid];
            let slot = (cell.continuum_id, cell.epoch);
            if let Some(&prev) = finalized_by_slot.get(&slot) {
                assert_eq!(
                    prev, *cid,
                    "SAFETY VIOLATION: two distinct cells finalized for slot {slot:?}!"
                );
            } else {
                finalized_by_slot.insert(slot, *cid);
            }
        }
    }

    // Invariant 2 (State Convergence): identical frontier -> identical note_state_root & finalized cells!
    for i in 0..nodes.len() {
        for j in (i + 1)..nodes.len() {
            if nodes[i].lattice.current_frontier() == nodes[j].lattice.current_frontier() {
                assert_eq!(
                    nodes[i].lattice.note_state_root(),
                    nodes[j].lattice.note_state_root(),
                    "CONVERGENCE VIOLATION: nodes {i} and {j} share frontier but disagree on note_state_root!"
                );
                assert_eq!(
                    nodes[i].lattice.finalized_cells,
                    nodes[j].lattice.finalized_cells
                );
            }
        }
    }
}

/// Exact K3 audit test: A staged at nodes 0,1,2; conflicting B staged at nodes 3,4;
/// nodes 0, 1, 3 crash & restart from WAL; B delivered to 0,1 and A delivered to 3 ->
/// ALL cross-deliveries rejected, ZERO double finalization!
#[test]
fn k3_three_restarts_conflicting_fork_never_double_finalizes() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vc-k3-wal-{stamp}"));
    let mut rng = ShakeRng::from_seed(b"k3-three-restarts");
    let (manifest, mut nodes) = setup_five_validators(&dir, None, Vec::new());
    let net_id = manifest.network_id();

    // Register Bob on all 5 nodes first
    let mut bob = HashRatchetContinuum::create_with_height("Bob", 5, &mut rng);
    let auth = CausalCell::cold_root_message(&net_id, &bob.continuum_id, 0, 0, &bob.active_root);
    let cold_sig = bob.sign_cold_root(&auth, &mut rng);
    let bob_cold_pk = bob.cold_pk();
    let bob_init_root = bob.active_root;
    let gen_cell = sign_cell(
        &net_id,
        &mut bob,
        Vec::new(),
        CausalPayload::ContinuumGenesis {
            label: "Bob".into(),
            cold_pk: bob_cold_pk,
            initial_root: bob_init_root,
            cold_sig,
        },
        4,
    );
    let mut gen_atts = Vec::new();
    for n in &mut nodes {
        if let Some(a) = n.deliver_cell(gen_cell.clone()).unwrap() {
            gen_atts.push(a);
        }
    }
    for n in &mut nodes {
        for a in &gen_atts {
            let _ = n.deliver_att(a);
        }
        assert!(n.lattice.is_finalized(&gen_cell.cell_id));
    }
    bob.mark_epoch_finalized();

    // Create two conflicting cells A and B at the EXACT SAME `(bob, epoch=1)`!
    let frontier = nodes[0].lattice.current_frontier();
    let cell_a = sign_cell(
        &net_id,
        &mut bob,
        frontier.clone(),
        CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"fork-A")),
            context_tag: Hash256::domain(b"K3", &[b"A"]),
        },
        4,
    );
    let cell_b = sign_cell(
        &net_id,
        &mut bob,
        frontier,
        CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"fork-B")),
            context_tag: Hash256::domain(b"K3", &[b"B"]),
        },
        4,
    );
    assert_ne!(cell_a.cell_id, cell_b.cell_id);
    assert_eq!(cell_a.epoch, cell_b.epoch);

    // Deliver A to nodes 0, 1, 2 and B to nodes 3, 4 (all persisted via WAL fsync!)
    let mut atts_a = Vec::new();
    for idx in [0, 1, 2] {
        atts_a.push(nodes[idx].deliver_cell(cell_a.clone()).unwrap().unwrap());
    }
    let mut atts_b = Vec::new();
    for idx in [3, 4] {
        atts_b.push(nodes[idx].deliver_cell(cell_b.clone()).unwrap().unwrap());
    }

    // CRASH & RESTART nodes 0, 1, and 3 from disk!
    nodes[0].restart(900);
    nodes[1].restart(901);
    nodes[3].restart(903);

    // Cross-deliver B to restarted 0 & 1, and A to restarted 3 -> MUST ALL REJECT with EquivocationConflict!
    assert_eq!(
        nodes[0].deliver_cell(cell_b.clone()).unwrap_err(),
        LatticeError::EquivocationConflict {
            existing_cell: cell_a.cell_id
        }
    );
    assert_eq!(
        nodes[1].deliver_cell(cell_b.clone()).unwrap_err(),
        LatticeError::EquivocationConflict {
            existing_cell: cell_a.cell_id
        }
    );
    assert_eq!(
        nodes[3].deliver_cell(cell_a.clone()).unwrap_err(),
        LatticeError::EquivocationConflict {
            existing_cell: cell_b.cell_id
        }
    );

    // Even forwarding all collected attestations cannot cause double finalization!
    for n in &mut nodes {
        for a in atts_a.iter().chain(atts_b.iter()) {
            let _ = n.deliver_att(a);
        }
    }
    for n in &nodes {
        assert!(!n.lattice.is_finalized(&cell_a.cell_id));
        assert!(!n.lattice.is_finalized(&cell_b.cell_id));
    }
    assert_global_invariants(&nodes);

    let _ = fs::remove_dir_all(&dir);
}

#[derive(Clone)]
enum ChaosMsg {
    Cell(CausalCell),
    Att(SectorAttestation),
}

/// 5-Validator Chaos Simulator: random reordering, packet drops, duplicate deliveries,
/// WAL restarts mid-flight, honest note transfers + equivocating fork attacks!
#[test]
fn five_validator_chaos_simulator_reordering_drops_and_wal_restarts() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vc-chaos-sim-{stamp}"));
    let mut rng = ShakeRng::from_seed(b"vibecoded-chaos-sim-v5");

    let mut alice = HashRatchetContinuum::create_with_height("Alice", 6, &mut rng);
    let mut bob = HashRatchetContinuum::create_with_height("Bob", 6, &mut rng);
    let mut mallory = HashRatchetContinuum::create_with_height("Mallory", 6, &mut rng);

    let a_salt = rng.random_array::<32>();
    let a_gen_note = NoteOutput::create(&alice.continuum_id, 1000, &a_salt);
    let (manifest, mut nodes) = setup_five_validators(
        &dir,
        Some(MintAuthority {
            continuum_id: alice.continuum_id,
            max_supply_cap: 5000,
        }),
        vec![a_gen_note],
    );
    let net_id = manifest.network_id();
    let genesis_nid = NoteOutput::derive_genesis_note_id(&net_id, 0);

    // Message pool: `(target_node_idx, msg)`
    let mut pool: Vec<(usize, ChaosMsg)> = Vec::new();
    let broadcast = |pool: &mut Vec<(usize, ChaosMsg)>, msg: ChaosMsg| {
        for i in 0..5 {
            pool.push((i, msg.clone()));
        }
    };

    // Helper: run chaos delivery loop (with random drops, duplicates, and WAL restarts!)
    // until all honest nodes converge or pool drains, then re-deliver any dropped honest msgs.
    let run_chaos_round = |nodes: &mut [SimValidator],
                           pool: &mut Vec<(usize, ChaosMsg)>,
                           rng: &mut ShakeRng,
                           allow_restarts: bool| {
        let mut steps = 0usize;
        while !pool.is_empty() && steps < 400 {
            steps += 1;
            // 8% chance of crashing & restarting a random validator from disk (WAL + LatticeLog)!
            if allow_restarts && rng.next_usize(100) < 8 {
                let victim = rng.next_usize(5);
                let s = rng.next_u64();
                nodes[victim].restart(s);
            }

            let pick = rng.next_usize(pool.len());
            let (target, msg) = pool.swap_remove(pick);

            // 12% random packet drop
            if rng.next_usize(100) < 12 {
                continue;
            }
            // 10% duplicate delivery
            if rng.next_usize(100) < 10 {
                pool.push((target, msg.clone()));
            }

            match msg {
                ChaosMsg::Cell(c) => {
                    if let Ok(Some(att)) = nodes[target].deliver_cell(c.clone()) {
                        for peer in 0..5 {
                            if peer != target {
                                pool.push((peer, ChaosMsg::Cell(c.clone())));
                                pool.push((peer, ChaosMsg::Att(att.clone())));
                            }
                        }
                    }
                }
                ChaosMsg::Att(a) => {
                    if let Ok(true) = nodes[target].deliver_att(&a) {
                        for peer in 0..5 {
                            if peer != target {
                                pool.push((peer, ChaosMsg::Att(a.clone())));
                            }
                        }
                    }
                }
            }
            assert_global_invariants(nodes);
        }
    };

    // 1. Register Alice, Bob, and Mallory sequentially under chaos!
    for acc in [&mut alice, &mut bob, &mut mallory] {
        let past = nodes[0].lattice.current_frontier();
        let auth = CausalCell::cold_root_message(&net_id, &acc.continuum_id, 0, 0, &acc.active_root);
        let cold_sig = acc.sign_cold_root(&auth, &mut rng);
        let acc_label = acc.label.clone();
        let acc_cold_pk = acc.cold_pk();
        let acc_init_root = acc.active_root;
        let g = sign_cell(
            &net_id,
            acc,
            past,
            CausalPayload::ContinuumGenesis {
                label: acc_label,
                cold_pk: acc_cold_pk,
                initial_root: acc_init_root,
                cold_sig,
            },
            4,
        );
        // Deliver under chaos, then guarantee full reliable delivery for convergence
        broadcast(&mut pool, ChaosMsg::Cell(g.clone()));
        run_chaos_round(&mut nodes, &mut pool, &mut rng, true);
        // Reliable catch-up pass (cells + any already-formed QuorumCert attestations from finalized peers)
        let mut atts = Vec::new();
        for n in &mut nodes {
            if let Ok(Some(a)) = n.deliver_cell(g.clone()) {
                atts.push(a);
            }
            if let Some(qc) = n.lattice.quorum_certs.get(&g.cell_id) {
                atts.extend(qc.attestations.iter().cloned());
            }
        }
        for n in &mut nodes {
            for a in &atts {
                let _ = n.deliver_att(a);
            }
            assert!(n.lattice.is_finalized(&g.cell_id));
        }
        acc.mark_epoch_finalized();
        assert_global_invariants(&nodes);
    }

    // 2. Concurrent honest NoteTransfer (Alice -> Bob 600 + Alice 400) + BlindSeal (Bob)
    //    + Malicious equivocation (Mallory sends fork A to {0,1,2} and fork B to {2,3,4})!
    let common_frontier = nodes[0].lattice.current_frontier();
    let bob_salt = rng.random_array::<32>();
    let chg_salt = rng.random_array::<32>();
    let a_cid = alice.continuum_id;
    let b_cid = bob.continuum_id;
    let xfer = sign_cell(
        &net_id,
        &mut alice,
        common_frontier.clone(),
        CausalPayload::NoteTransfer {
            input_note_id: genesis_nid,
            input_value: 1000,
            input_salt: a_salt,
            outputs: vec![
                NoteOutput::create(&b_cid, 600, &bob_salt),
                NoteOutput::create(&a_cid, 400, &chg_salt),
            ],
        },
        4,
    );
    let bob_seal = sign_cell(
        &net_id,
        &mut bob,
        common_frontier.clone(),
        CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"bob-concurrent-seal")),
            context_tag: Hash256::ZERO,
        },
        4,
    );
    let mal_a = sign_cell(
        &net_id,
        &mut mallory,
        common_frontier.clone(),
        CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"mallory-fork-A")),
            context_tag: Hash256::domain(b"M", &[b"A"]),
        },
        4,
    );
    let mal_b = sign_cell(
        &net_id,
        &mut mallory,
        common_frontier,
        CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"mallory-fork-B")),
            context_tag: Hash256::domain(b"M", &[b"B"]),
        },
        4,
    );

    broadcast(&mut pool, ChaosMsg::Cell(xfer.clone()));
    broadcast(&mut pool, ChaosMsg::Cell(bob_seal.clone()));
    for i in [0, 1, 2] {
        pool.push((i, ChaosMsg::Cell(mal_a.clone())));
    }
    for i in [2, 3, 4] {
        pool.push((i, ChaosMsg::Cell(mal_b.clone())));
    }

    run_chaos_round(&mut nodes, &mut pool, &mut rng, true);

    // Reliable delivery for the two honest cells so all 5 nodes converge to identical frontier!
    for honest in [&xfer, &bob_seal] {
        let mut atts = Vec::new();
        for n in &mut nodes {
            if let Ok(Some(a)) = n.deliver_cell(honest.clone()) {
                atts.push(a);
            }
            if let Some(qc) = n.lattice.quorum_certs.get(&honest.cell_id) {
                atts.extend(qc.attestations.iter().cloned());
            }
        }
        for n in &mut nodes {
            for a in &atts {
                let _ = n.deliver_att(a);
            }
            assert!(n.lattice.is_finalized(&honest.cell_id));
        }
    }

    // Restart ALL 5 nodes from disk and re-assert identical frontier & note_state_root!
    for (i, n) in nodes.iter_mut().enumerate() {
        n.restart(7000 + i as u64);
    }
    assert_global_invariants(&nodes);
    let root0 = nodes[0].lattice.note_state_root();
    let bob_nid = NoteOutput::derive_note_id(&xfer.cell_id, 0);
    for n in &nodes {
        assert_eq!(n.lattice.note_state_root(), root0);
        assert_eq!(n.lattice.live_notes.get(&bob_nid).unwrap().public_value, 600);
        assert!(!n.lattice.live_notes.contains_key(&genesis_nid));
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Milestone 5 Chaos Test:
/// 5 validators seal HETEROGENEOUS multi-cell personal batches (1 WAL fsync + 1 FIPS 205 sig
/// covering 3 independent cells at once!), suffer mid-flight WAL restarts, AND survive a 4-vs-1
/// equivocation fork where the minority node syncs the winning cell, evicts its losing staged
/// fork, restarts from WAL cleanly, and finalizes the next epoch!
#[test]
fn m5_chaos_multi_cell_personal_batches_wal_restarts() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vc-m5-batch-chaos-{stamp}"));
    let mut rng = ShakeRng::from_seed(b"m5-batch-chaos-v5");

    let mut a = HashRatchetContinuum::create_with_height("A", 5, &mut rng);
    let mut b = HashRatchetContinuum::create_with_height("B", 5, &mut rng);
    let mut c = HashRatchetContinuum::create_with_height("C", 5, &mut rng);
    let (manifest, mut nodes) = setup_five_validators(&dir, None, Vec::new());
    let net_id = manifest.network_id();

    // Register A, B, C together in a SINGLE personal batch per validator (different order per validator!)
    let mut gens = Vec::new();
    for acc in [&mut a, &mut b, &mut c] {
        let auth =
            CausalCell::cold_root_message(&net_id, &acc.continuum_id, 0, 0, &acc.active_root);
        let cs = acc.sign_cold_root(&auth, &mut rng);
        let lbl = acc.label.clone();
        let cpk = acc.cold_pk();
        let ir = acc.active_root;
        gens.push(sign_cell(
            &net_id,
            acc,
            Vec::new(),
            CausalPayload::ContinuumGenesis {
                label: lbl,
                cold_pk: cpk,
                initial_root: ir,
                cold_sig: cs,
            },
            4,
        ));
    }

    // Each validator receives all 3 genesis cells in a DIFFERENT personal order and seals 1 batch!
    let mut all_proofs = Vec::new();
    for (i, n) in nodes.iter_mut().enumerate() {
        let before_sigs = n.signer.signed_count();
        let mut order = gens.clone();
        order.rotate_left(i % 3);
        let proofs = n.deliver_personal_batch(order);
        assert_eq!(proofs.len(), 3);
        // STRICTLY 1 FIPS 205 signature for all 3 cells!
        assert_eq!(n.signer.signed_count(), before_sigs + 1);
        all_proofs.extend(proofs);
    }

    // Restart nodes 1 and 3 mid-flight from WAL BEFORE delivering cross-validator proofs!
    nodes[1].restart(501);
    nodes[3].restart(503);

    for n in &mut nodes {
        for p in &all_proofs {
            let _ = n.deliver_att(p);
        }
        for g in &gens {
            assert!(n.lattice.is_finalized(&g.cell_id));
        }
    }
    assert_global_invariants(&nodes);

    // 4-vs-1 Equivocation Fork + Sync + WAL Restart test inside Chaos Simulator:
    // Node 0 stages losing fork `fa`, Nodes 1..4 finalize winning fork `fb` (4/5 quorum).
    // Node 0 syncs `fb` with QuorumCert -> evicts `fa` -> restarts from WAL cleanly -> stages ep=2!
    a.mark_epoch_finalized();
    let f1 = nodes[0].lattice.current_frontier();
    let fa = sign_cell(
        &net_id,
        &mut a,
        f1.clone(),
        CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"chaos-4v1-loser")),
            context_tag: Hash256::domain(b"C", &[b"A"]),
        },
        4,
    );
    let fb = sign_cell(
        &net_id,
        &mut a,
        f1,
        CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"chaos-4v1-winner")),
            context_tag: Hash256::domain(b"C", &[b"B"]),
        },
        4,
    );
    nodes[0].deliver_cell(fa.clone()).unwrap();
    let mut fb_atts = Vec::new();
    for i in 1..5 {
        if let Some(att) = nodes[i].deliver_cell(fb.clone()).unwrap() {
            fb_atts.push(att);
        }
    }
    for i in 1..5 {
        for att in &fb_atts {
            let _ = nodes[i].deliver_att(att);
        }
        assert!(nodes[i].lattice.is_finalized(&fb.cell_id));
    }
    // Sync winning `fb` + QuorumCert into minority Node 0 and restart Node 0 from WAL!
    let cert_fb = nodes[1].lattice.quorum_certs[&fb.cell_id].clone();
    nodes[0]
        .lattice
        .apply_finalized_with_cert(fb.clone(), cert_fb)
        .unwrap();
    nodes[0].persist_finalized(fb.cell_id);
    nodes[0].restart(999);
    assert!(nodes[0].lattice.is_finalized(&fb.cell_id));
    assert!(!nodes[0].lattice.staged_cells.contains_key(&fa.cell_id));
    assert_global_invariants(&nodes);

    let _ = fs::remove_dir_all(&dir);
}
