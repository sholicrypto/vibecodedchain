//! Quarantined Physics Lab Constellation (`lab` workbench — NOT production network transport).

use crate::cell::{
    BatchInclusionProof, CausalCell, CausalPayload, SectorAttestation, ValidatorBatchHeader,
    ValidatorBatchSig, build_personal_batch_merkle,
};
use crate::consensus::{CausalLattice, LatticeError};
use crate::continuum::HashRatchetContinuum;
use crate::manifest::{MintAuthority, NetworkManifest, ValidatorEntry};
use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::keccak::{Hash256, Hash512};
use lc_minicrypt::slh_dsa::{N, SlhPublicKey, SlhSecretKey};
use lc_quantum::channel::EprPhysicsChannel;
use lc_quantum::diqkd::{DiQkdConfig, DiQkdReport, run_diqkd_session};
use lc_quantum::otp::{OtpError, OtpTape};
use lc_spacetime::mpc::OtpMesh;
use lc_spacetime::qvault::DecentralizedQuantumVault;
use lc_spacetime::relativistic::{PlanetarySectors, SpacetimeCoord};

pub struct SectorNode {
    pub sector_id: u16,
    pub name: &'static str,
    pub base_coord: SpacetimeCoord,
    slh_sk: SlhSecretKey,
}

impl SectorNode {
    pub fn pk(&self) -> SlhPublicKey {
        self.slh_sk.public_key()
    }

    pub fn attest_cell(
        &self,
        network_id: &Hash256,
        validator_set_version: u32,
        batch_seq: u64,
        note_state_root: Hash256,
        cell: &CausalCell,
        unix_ms: u64,
        rng: &mut ShakeRng,
    ) -> SectorAttestation {
        let (merkle_root, paths) = build_personal_batch_merkle(&[cell.cell_id]);
        let header = ValidatorBatchHeader {
            network_id: *network_id,
            validator_set_version,
            validator_id: self.sector_id,
            batch_seq,
            merkle_root,
            count: 1,
            attested_unix_ms: unix_ms,
            info_note_state_root: note_state_root,
        };
        let msg = header.signing_message();
        let addrnd = rng.random_array::<N>();
        let slh_sig = self.slh_sk.sign_pure(&msg, b"VC-BATCH-V5", Some(addrnd));
        BatchInclusionProof {
            cell_id: cell.cell_id,
            leaf_index: 0,
            merkle_siblings: paths[0].clone(),
            batch: ValidatorBatchSig { header, slh_sig },
        }
    }
}

pub struct PlanetaryConstellation {
    pub manifest: NetworkManifest,
    pub sectors: Vec<SectorNode>,
    pub diqkd_reports: Vec<DiQkdReport>,
    pub otp_mesh: OtpMesh,
    pub consensus_otp_tapes: Vec<(OtpTape, OtpTape)>,
    pub quantum_vault: DecentralizedQuantumVault,
    pub lattice: CausalLattice,
    pub clock_ms: u64,
    pub consensus_otp_bytes_burned: usize,
}

impl PlanetaryConstellation {
    pub fn bootstrap(rng: &mut ShakeRng) -> Self {
        Self::bootstrap_with_authority(rng, None)
    }

    pub fn bootstrap_with_authority(
        rng: &mut ShakeRng,
        mint_authority: Option<MintAuthority>,
    ) -> Self {
        let specs = [
            ("Tokyo", PlanetarySectors::tokyo(0.0)),
            ("Frankfurt", PlanetarySectors::frankfurt(0.0)),
            ("São Paulo", PlanetarySectors::sao_paulo(0.0)),
            ("Reykjavik", PlanetarySectors::reykjavik(0.0)),
            ("Singapore", PlanetarySectors::singapore(0.0)),
        ];

        let mut sectors = Vec::with_capacity(5);
        let mut validators = Vec::with_capacity(5);
        for (i, (name, coord)) in specs.into_iter().enumerate() {
            let sk = SlhSecretKey::generate(rng);
            validators.push(ValidatorEntry {
                sector_id: i as u16,
                name: name.to_string(),
                pk: sk.public_key(),
                public_addr: format!("127.0.0.1:{}", 9101 + i),
                dark_addr: format!("127.0.0.1:{}", 9201 + i),
            });
            sectors.push(SectorNode {
                sector_id: i as u16,
                name,
                base_coord: coord,
                slh_sk: sk,
            });
        }

        let diqkd_cfg = DiQkdConfig {
            total_rounds: 18_000,
            bell_test_fraction: 0.30,
            qber_sample_fraction: 0.10,
            security_margin_bits: 128,
        };

        let mut diqkd_reports = Vec::new();
        let mut trunk_tapes: Vec<(OtpTape, OtpTape)> = Vec::new();
        for _ in 0..5 {
            let seed = rng.random_array::<32>();
            let mut ch_rng = ShakeRng::from_seed(&seed);
            let mut fiber = EprPhysicsChannel::realistic_fiber(0.97, ch_rng.clone());
            let (mut a_tape, mut b_tape, rep) =
                run_diqkd_session(&mut fiber, &diqkd_cfg, &mut ch_rng)
                    .expect("honest fiber DI-QKD simulation must succeed");
            let (a2, b2, _) = run_diqkd_session(&mut fiber, &diqkd_cfg, &mut ch_rng)
                .expect("second DI-QKD simulation batch must succeed");
            a_tape.replenish(a2);
            b_tape.replenish(b2);
            diqkd_reports.push(rep);
            trunk_tapes.push((a_tape, b_tape));
        }

        let otp_mesh = OtpMesh::from_tape_factory(5, |_i, _j| {
            let mut key = vec![0u8; 4096];
            rng.fill_bytes(&mut key);
            (OtpTape::new(key.clone()), OtpTape::new(key))
        });

        let quantum_vault = DecentralizedQuantumVault::new(5, 2);
        let mut manifest =
            NetworkManifest::new(validators, 4, Vec::new(), mint_authority).expect("valid manifest");
        manifest.min_antispam_bits = 10;
        manifest.genesis_antispam_bits = 10;
        let lattice = CausalLattice::from_manifest(&manifest).expect("lattice from manifest");

        Self {
            manifest,
            sectors,
            diqkd_reports,
            otp_mesh,
            consensus_otp_tapes: trunk_tapes,
            quantum_vault,
            lattice,
            clock_ms: 1_700_000_000_000,
            consensus_otp_bytes_burned: 0,
        }
    }

    pub fn build_cell(
        &self,
        continuum: &mut HashRatchetContinuum,
        payload: CausalPayload,
    ) -> CausalCell {
        let leaf = continuum.reserve_normal_leaf().expect("reserve leaf");
        let mut past_cone = self.lattice.current_frontier();
        past_cone.truncate(32);
        let network_id = self.lattice.network_id;
        let payload_digest = payload.digest();
        let bits = match &payload {
            CausalPayload::ContinuumGenesis { .. } => self.lattice.genesis_antispam_bits,
            _ => self.lattice.min_antispam_bits,
        };
        let dig = CausalCell::compute_signing_digest(
            &network_id,
            &past_cone,
            &continuum.continuum_id,
            continuum.epoch,
            continuum.tree_epoch,
            leaf,
            &payload_digest,
        );
        let sig = continuum.sign_reserved_leaf(leaf, &dig);
        let mut cell = CausalCell {
            network_id,
            cell_id: CausalCell::compute_cell_id(&dig, &sig),
            past_cone,
            continuum_id: continuum.continuum_id,
            epoch: continuum.epoch,
            tree_epoch: continuum.tree_epoch,
            payload,
            account_sig: sig,
            spam_nonce: 0,
        };
        cell.stamp_antispam(bits);
        cell
    }

    pub fn submit_and_finalize(
        &mut self,
        cell: CausalCell,
        rng: &mut ShakeRng,
    ) -> Result<(Hash512, usize), String> {
        let cell_id = self
            .lattice
            .stage_cell(cell.clone())
            .map_err(|e| format!("Lattice stage rejected: {e:?}"))?;

        let mut finalized_by = 0usize;
        let bseq = self.lattice.cells.len() as u64 + 1;
        let nsr = self.lattice.note_state_root();
        for idx in 0..self.sectors.len() {
            let att = self.sectors[idx].attest_cell(
                &self.lattice.network_id,
                self.lattice.validator_set_version,
                bseq,
                nsr,
                &cell,
                self.clock_ms + idx as u64,
                rng,
            );

            let mut wire_bytes = Vec::with_capacity(2 + 64 + 8);
            wire_bytes.extend_from_slice(&att.sector_id().to_le_bytes());
            wire_bytes.extend_from_slice(&att.cell_id.0);
            wire_bytes.extend_from_slice(&att.batch.header.attested_unix_ms.to_le_bytes());

            let (tx, rx) = &mut self.consensus_otp_tapes[idx];
            let before = tx.burned_bytes();
            let frame = tx
                .encrypt_and_auth(&wire_bytes)
                .map_err(|e: OtpError| format!("OTP send error: {e:?}"))?;
            let verified_wire = rx
                .decrypt_and_verify(&frame)
                .map_err(|e: OtpError| format!("OTP verify error: {e:?}"))?;
            assert_eq!(verified_wire, wire_bytes);
            self.consensus_otp_bytes_burned += tx.burned_bytes() - before;

            self.lattice
                .record_attestation(&att)
                .map_err(|e: LatticeError| format!("Attestation error: {e:?}"))?;
            finalized_by += 1;
        }

        self.clock_ms += 50;
        Ok((cell_id, finalized_by))
    }
}
