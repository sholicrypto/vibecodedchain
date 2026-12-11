//! Causal Cell v0.4 — with SHAKE256 Anti-Spam Stamp, Minicrypt Shielded Notes, and QuorumCert.
//!
//! Zero legacy blockchain standards: no blocks, no gas, no EVM, no UTXO scripts, no PoW mining.

use lc_minicrypt::keccak::{Hash256, Hash512, Sponge};
use lc_minicrypt::sphincs::{SphincsPublicKey, SphincsSignature};
use lc_minicrypt::stark::StarkProof;
use lc_minicrypt::wots::{WotsPublicKey, WotsSignature};
use lc_spacetime::qvault::QuantumRedemptionReceipt;
use lc_spacetime::relativistic::{RelativisticCommitTranscript, SpacetimeCoord};

/// Default client-side anti-spam friction: 12 leading zero bits (~4,096 SHAKE256 hashes ~ 0.4 ms).
/// Invisible to honest humans, stops 1M-cell gasless spam floods cold!
pub const DEFAULT_ANTISPAM_BITS: u32 = 12;

/// Pure-Minicrypt Note Commitment (`SHA3-512`) for scalable 100k-user value transfers without UTXO scripts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NoteCommitment {
    pub commitment: Hash512,
    /// Public value for Plane-1 transparent post-quantum notes (0 if private IT-MPC/STARK backed).
    pub public_value: u64,
}

impl NoteCommitment {
    pub fn create(owner_continuum: &Hash512, value: u64, salt: &[u8; 32]) -> Self {
        let commitment = Hash512::domain(
            b"VC-MINICRYPT-NOTE-COMM",
            &[&owner_continuum.0, &value.to_le_bytes(), salt],
        );
        Self {
            commitment,
            public_value: value,
        }
    }

    pub fn derive_nullifier(owner_continuum: &Hash512, value: u64, salt: &[u8; 32]) -> Hash512 {
        Hash512::domain(
            b"VC-MINICRYPT-NOTE-NULLIFIER",
            &[&owner_continuum.0, &value.to_le_bytes(), salt],
        )
    }
}

/// Payload embedded in a Causal Cell (every variant derives strictly from Pillars 1, 2, or 3).
#[derive(Clone, Debug)]
pub enum CausalPayload {
    /// Registers a new Hash-Ratchet Continuum root using stateless SPHINCS+.
    ContinuumGenesis {
        label: String,
        sphincs_pk: SphincsPublicKey,
        sphincs_sig: SphincsSignature,
    },
    /// Private state transition proven by True-ZK F_{p^2} DEEP-FRI STARK (zero curves/setup).
    StarkPrivateTransition {
        memo: String,
        proof: StarkProof,
    },
    /// Relativistic speed-of-light anti-frontrunning commitment (`|dt| < d / c`).
    RelativisticIntent {
        memo: String,
        transcript: RelativisticCommitTranscript,
    },
    /// Unclonable Quantum Money transfer verified blindly inside BGW IT-MPC over OTP.
    QuantumMoneyTransfer {
        memo: String,
        receipt: QuantumRedemptionReceipt,
    },
    /// Permanently anchors ONLY a blind 512-bit SHA3-512 content digest + 256-bit context tag!
    CausalSeal {
        content_hash: Hash512,
        context_tag: Hash256,
    },
    /// Scalable 100k-user Post-Quantum Note Mint (for authorized pool/genesis issuance).
    NoteMint {
        output: NoteCommitment,
    },
    /// Scalable 100k-user Post-Quantum Note Transfer (Nullifier + conservation verified on-lattice!).
    /// Spends an existing committed note via its unique `nullifier` (opened by `input_salt`),
    /// producing conserved output notes (`sum(outputs) == input_value`) — zero double-spend!
    NoteTransfer {
        input_commitment: Hash512,
        input_value: u64,
        input_salt: [u8; 32],
        nullifier: Hash512,
        outputs: Vec<NoteCommitment>,
    },
    /// Cold SPHINCS+ root recovery rotating an orphaned ratchet to a fresh WOTS+ key.
    ColdRootRecovery {
        sphincs_sig: SphincsSignature,
    },
}

impl CausalPayload {
    pub fn digest(&self) -> Hash512 {
        match self {
            CausalPayload::ContinuumGenesis {
                label, sphincs_pk, ..
            } => Hash512::domain(
                b"VC-PAYLOAD-GENESIS",
                &[label.as_bytes(), &sphincs_pk.pk_seed, &sphincs_pk.root.0],
            ),
            CausalPayload::StarkPrivateTransition { memo, proof } => Hash512::domain(
                b"VC-PAYLOAD-STARK",
                &[
                    memo.as_bytes(),
                    &proof.public_inputs.total_supply.to_le_bytes(),
                    &proof.public_inputs.init_acc.to_le_bytes(),
                    &proof.public_inputs.final_acc.to_le_bytes(),
                    &proof.trace_root.0,
                    &proof.comp_root.0,
                    &proof.fri_final_constant.to_le_bytes(),
                ],
            ),
            CausalPayload::RelativisticIntent { memo, transcript } => Hash512::domain(
                b"VC-PAYLOAD-RELATIVISTIC",
                &[memo.as_bytes(), &transcript.digest().0],
            ),
            CausalPayload::QuantumMoneyTransfer { memo, receipt } => Hash512::domain(
                b"VC-PAYLOAD-QMONEY",
                &[
                    memo.as_bytes(),
                    &receipt.burned_serial.0,
                    &receipt.fresh_serial.0,
                    &receipt.denomination.to_le_bytes(),
                ],
            ),
            CausalPayload::CausalSeal {
                content_hash,
                context_tag,
            } => Hash512::domain(
                b"VC-PAYLOAD-BLIND-SEAL",
                &[&content_hash.0, &context_tag.0],
            ),
            CausalPayload::NoteMint { output } => Hash512::domain(
                b"VC-PAYLOAD-NOTE-MINT",
                &[&output.commitment.0, &output.public_value.to_le_bytes()],
            ),
            CausalPayload::NoteTransfer {
                input_commitment,
                input_value,
                input_salt,
                nullifier,
                outputs,
            } => {
                let mut out_bytes = Vec::with_capacity(outputs.len() * 72);
                for o in outputs {
                    out_bytes.extend_from_slice(&o.commitment.0);
                    out_bytes.extend_from_slice(&o.public_value.to_le_bytes());
                }
                Hash512::domain(
                    b"VC-PAYLOAD-NOTE-XFER",
                    &[
                        &input_commitment.0,
                        &input_value.to_le_bytes(),
                        input_salt,
                        &nullifier.0,
                        &out_bytes,
                    ],
                )
            }
            CausalPayload::ColdRootRecovery { .. } => {
                Hash512::domain(b"VC-PAYLOAD-RECOVERY", &[b"cold-override"])
            }
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            CausalPayload::ContinuumGenesis { .. } => "ContinuumGenesis(SPHINCS+)",
            CausalPayload::StarkPrivateTransition { .. } => "StarkPrivateTransition(F_p2-ZK)",
            CausalPayload::RelativisticIntent { .. } => "RelativisticIntent(|dt|<d/c)",
            CausalPayload::QuantumMoneyTransfer { .. } => "QuantumMoneyTransfer(QMoney+BGW)",
            CausalPayload::CausalSeal { .. } => "BlindSeal(SHA3-512)",
            CausalPayload::NoteMint { .. } => "NoteMint(SHA3-512)",
            CausalPayload::NoteTransfer { .. } => "NoteTransfer(Nullifier)",
            CausalPayload::ColdRootRecovery { .. } => "ColdRootRecovery(SPHINCS+)",
        }
    }
}

/// Counts leading zero bits in a 32-byte digest.
fn leading_zero_bits(bytes: &[u8; 32]) -> u32 {
    let mut zeros = 0u32;
    for &b in bytes {
        if b == 0 {
            zeros += 8;
        } else {
            zeros += b.leading_zeros();
            break;
        }
    }
    zeros
}

/// Evaluates the client-side anti-spam SHAKE256 stamp for `(cell_id, spam_nonce)`.
pub fn antispam_hash(cell_id: &Hash512, spam_nonce: u64) -> [u8; 32] {
    let mut s = Sponge::shake256();
    s.absorb(b"VC-ANTISPAM-V4");
    s.absorb(&cell_id.0);
    s.absorb(&spam_nonce.to_le_bytes());
    s.squeeze_array::<32>()
}

/// Verifies that `(cell_id, spam_nonce)` satisfies at least `min_bits` leading zero bits.
pub fn verify_antispam(cell_id: &Hash512, spam_nonce: u64, min_bits: u32) -> bool {
    if min_bits == 0 {
        return true;
    }
    leading_zero_bits(&antispam_hash(cell_id, spam_nonce)) >= min_bits
}

/// Finds a gasless client-side anti-spam nonce satisfying `min_bits` (~0.4 ms for 12 bits).
pub fn solve_antispam(cell_id: &Hash512, min_bits: u32) -> u64 {
    let mut nonce = 0u64;
    while !verify_antispam(cell_id, nonce, min_bits) {
        nonce += 1;
    }
    nonce
}

/// A single Causal Cell in Vibecoded Chain's 4D Minkowski Causal Lattice.
#[derive(Clone, Debug)]
pub struct CausalCell {
    pub cell_id: Hash512,
    pub past_cone: Vec<Hash512>,
    pub origin: SpacetimeCoord,
    pub continuum_id: Hash512,
    pub epoch: u64,
    pub wots_pk: WotsPublicKey,
    pub next_wots_pk: WotsPublicKey,
    pub payload: CausalPayload,
    pub ratchet_sig: WotsSignature,
    /// Gasless client-side SHAKE256 anti-spam stamp (NOT PoW mining — zero block rewards!).
    pub spam_nonce: u64,
}

impl CausalCell {
    pub fn compute_signing_digest(
        past_cone: &[Hash512],
        origin: &SpacetimeCoord,
        continuum_id: &Hash512,
        epoch: u64,
        wots_pk: &WotsPublicKey,
        next_wots_pk: &WotsPublicKey,
        payload_digest: &Hash512,
    ) -> Hash256 {
        let mut parent_bytes = Vec::with_capacity(past_cone.len() * 64);
        for p in past_cone {
            parent_bytes.extend_from_slice(&p.0);
        }
        Hash256::domain(
            b"VC-CAUSAL-CELL-SIGN",
            &[
                &parent_bytes,
                &origin.to_bytes(),
                &continuum_id.0,
                &epoch.to_le_bytes(),
                &wots_pk.pk_seed,
                &wots_pk.root.0,
                &next_wots_pk.pk_seed,
                &next_wots_pk.root.0,
                &payload_digest.0,
            ],
        )
    }

    pub fn compute_cell_id(signing_digest: &Hash256, ratchet_sig: &WotsSignature) -> Hash512 {
        Hash512::domain(
            b"VC-CAUSAL-CELL-ID",
            &[&signing_digest.0, &ratchet_sig.to_bytes()],
        )
    }

    pub fn signing_digest(&self) -> Hash256 {
        Self::compute_signing_digest(
            &self.past_cone,
            &self.origin,
            &self.continuum_id,
            self.epoch,
            &self.wots_pk,
            &self.next_wots_pk,
            &self.payload.digest(),
        )
    }

    /// Attaches a valid gasless SHAKE256 anti-spam stamp for `min_bits`.
    pub fn stamp_antispam(&mut self, min_bits: u32) {
        self.spam_nonce = solve_antispam(&self.cell_id, min_bits);
    }

    pub fn cold_root_message(
        continuum_id: &Hash512,
        epoch: u64,
        initial_wots_pk: &WotsPublicKey,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"VC-COLD-ROOT-AUTH");
        out.extend_from_slice(&continuum_id.0);
        out.extend_from_slice(&epoch.to_le_bytes());
        out.extend_from_slice(&initial_wots_pk.pk_seed);
        out.extend_from_slice(&initial_wots_pk.root.0);
        out
    }
}

/// Sector attestation witnessing a Causal Cell during Two-Phase Leaderless Hash-Quorum Collapse.
#[derive(Clone, Debug)]
pub struct SectorAttestation {
    pub sector_id: u16,
    pub cell_id: Hash512,
    pub attested_at: SpacetimeCoord,
    pub sphincs_sig: SphincsSignature,
}

/// Persistent Irreversible Finality Proof: `>= quorum_threshold` distinct valid SPHINCS+ attestations!
#[derive(Clone, Debug)]
pub struct QuorumCert {
    pub cell_id: Hash512,
    pub attestations: Vec<SectorAttestation>,
}
