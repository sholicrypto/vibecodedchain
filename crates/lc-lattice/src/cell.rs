//! Causal Cell v0.5 — FIPS 205 `SLH-DSA-SHAKE-128f` & XMSS Account Tree Cells.
//!
//! Structural improvements in Milestone 2:
//! - Eliminated `wots_pk` / `next_wots_pk` ratchet fields completely: every cell carries a
//!   740-byte (at h=10, 744B serialized) randomized FIPS 205 `XmssAccountSig` (`leaf_idx`,
//!   16-byte randomizer, WOTS+ chains, Merkle auth path).
//! - Added `TreeRollover` (signed by last 8 reserved leaves) and updated `ContinuumGenesis` &
//!   `ColdRootRecovery` to exact NIST FIPS 205 `SLH-DSA-SHAKE-128f`.
//! - `cell_id` covers EVERY byte of the cell except `spam_nonce` (including `network_id`,
//!   `tree_epoch`, `leaf_idx`, full canonical `payload`, and full `account_sig`).

use lc_minicrypt::keccak::{Hash256, Hash512, Sponge};
use lc_minicrypt::slh_dsa::{SlhPublicKey, SlhSignature, XmssAccountRoot, XmssAccountSig};

/// Default client-side anti-spam friction for normal cells (16 leading zero bits).
pub const DEFAULT_ANTISPAM_BITS: u32 = 16;
/// Heavier anti-spam friction for free `ContinuumGenesis` registration (22 leading zero bits).
pub const DEFAULT_GENESIS_ANTISPAM_BITS: u32 = 22;

/// Transparent Post-Quantum Hash Note output (`commitment` binds owner continuum, value, and salt).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NoteOutput {
    pub commitment: Hash512,
    pub public_value: u64,
}

impl NoteOutput {
    pub fn create(owner_continuum: &Hash512, value: u64, salt: &[u8; 32]) -> Self {
        let commitment = Hash512::domain(
            b"VC-MINICRYPT-NOTE-COMM-V5",
            &[&owner_continuum.0, &value.to_le_bytes(), salt],
        );
        Self {
            commitment,
            public_value: value,
        }
    }

    pub fn derive_note_id(cell_id: &Hash512, output_index: u32) -> Hash512 {
        Hash512::domain(
            b"VC-NOTE-ID-V5",
            &[&cell_id.0, &output_index.to_le_bytes()],
        )
    }

    pub fn derive_genesis_note_id(network_id: &Hash256, index: u32) -> Hash512 {
        Hash512::domain(
            b"VC-GENESIS-NOTE-ID-V5",
            &[&network_id.0, &index.to_le_bytes()],
        )
    }
}

/// Out-of-band recipient handoff receipt for spending a received transparent note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteReceipt {
    pub note_id: Hash512,
    pub value: u64,
    pub salt: [u8; 32],
}

impl NoteReceipt {
    pub fn to_hex(&self) -> String {
        let mut raw = Vec::with_capacity(64 + 8 + 32);
        raw.extend_from_slice(&self.note_id.0);
        raw.extend_from_slice(&self.value.to_le_bytes());
        raw.extend_from_slice(&self.salt);
        let mut out = String::with_capacity(raw.len() * 2);
        for b in raw {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    pub fn from_hex(s: &str) -> Result<Self, &'static str> {
        let s = s.trim();
        if s.len() != (64 + 8 + 32) * 2 {
            return Err("invalid receipt hex length");
        }
        let mut bytes = [0u8; 104];
        for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
            let hi = hex_nibble(chunk[0]).ok_or("invalid hex char")?;
            let lo = hex_nibble(chunk[1]).ok_or("invalid hex char")?;
            bytes[i] = (hi << 4) | lo;
        }
        let note_id = Hash512(bytes[0..64].try_into().unwrap());
        let value = u64::from_le_bytes(bytes[64..72].try_into().unwrap());
        let salt: [u8; 32] = bytes[72..104].try_into().unwrap();
        Ok(Self {
            note_id,
            value,
            salt,
        })
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Consensus-layer Causal Cell payloads (strictly pure Minicrypt).
#[derive(Clone, Debug)]
pub enum CausalPayload {
    /// Registers a new Continuum anchored by a cold FIPS 205 `SLH-DSA-SHAKE-128f` root and
    /// initial hot XMSS account tree (`tree_epoch = 0`).
    ContinuumGenesis {
        label: String,
        cold_pk: SlhPublicKey,
        initial_root: XmssAccountRoot,
        cold_sig: SlhSignature,
    },
    /// Anchors ONLY a blind 512-bit SHA3-512 content digest + 256-bit context tag.
    CausalSeal {
        content_hash: Hash512,
        context_tag: Hash256,
    },
    /// Controlled Post-Quantum Note Mint (ONLY valid for manifest's `mint_authority` within cap).
    NoteMint {
        output: NoteOutput,
    },
    /// Transparent Post-Quantum Note Transfer keyed by unique `note_id = H(cell_id, output_index)`.
    NoteTransfer {
        input_note_id: Hash512,
        input_value: u64,
        input_salt: [u8; 32],
        outputs: Vec<NoteOutput>,
    },
    /// Planned hot XMSS tree rotation signed by one of the last 8 reserved leaves of current tree.
    TreeRollover {
        new_root: XmssAccountRoot,
    },
    /// Emergency recovery signed by cold FIPS 205 `SLH-DSA-SHAKE-128f` root + leaf 0 of `new_root`.
    ColdRootRecovery {
        new_root: XmssAccountRoot,
        cold_sig: SlhSignature,
    },
}

fn append_xmss_root(out: &mut Vec<u8>, r: &XmssAccountRoot) {
    out.extend_from_slice(&r.pk_seed);
    out.extend_from_slice(&r.root);
    out.push(r.height);
}

impl CausalPayload {
    /// Canonical serialization of EVERY single byte of this payload variant.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            CausalPayload::ContinuumGenesis {
                label,
                cold_pk,
                initial_root,
                cold_sig,
            } => {
                out.push(1);
                out.extend_from_slice(&(label.len() as u32).to_le_bytes());
                out.extend_from_slice(label.as_bytes());
                out.extend_from_slice(&cold_pk.to_bytes());
                append_xmss_root(&mut out, initial_root);
                out.extend_from_slice(&(cold_sig.0.len() as u32).to_le_bytes());
                out.extend_from_slice(&cold_sig.0);
            }
            CausalPayload::CausalSeal {
                content_hash,
                context_tag,
            } => {
                out.push(5);
                out.extend_from_slice(&content_hash.0);
                out.extend_from_slice(&context_tag.0);
            }
            CausalPayload::ColdRootRecovery { new_root, cold_sig } => {
                out.push(6);
                append_xmss_root(&mut out, new_root);
                out.extend_from_slice(&(cold_sig.0.len() as u32).to_le_bytes());
                out.extend_from_slice(&cold_sig.0);
            }
            CausalPayload::NoteMint { output } => {
                out.push(7);
                out.extend_from_slice(&output.commitment.0);
                out.extend_from_slice(&output.public_value.to_le_bytes());
            }
            CausalPayload::NoteTransfer {
                input_note_id,
                input_value,
                input_salt,
                outputs,
            } => {
                out.push(8);
                out.extend_from_slice(&input_note_id.0);
                out.extend_from_slice(&input_value.to_le_bytes());
                out.extend_from_slice(input_salt);
                out.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
                for o in outputs {
                    out.extend_from_slice(&o.commitment.0);
                    out.extend_from_slice(&o.public_value.to_le_bytes());
                }
            }
            CausalPayload::TreeRollover { new_root } => {
                out.push(9);
                append_xmss_root(&mut out, new_root);
            }
        }
        out
    }

    pub fn digest(&self) -> Hash512 {
        Hash512::domain(b"VC-PAYLOAD-CANONICAL-V5", &[&self.canonical_bytes()])
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            CausalPayload::ContinuumGenesis { .. } => "ContinuumGenesis(FIPS205)",
            CausalPayload::CausalSeal { .. } => "BlindSeal(SHA3-512)",
            CausalPayload::NoteMint { .. } => "NoteMint(Authorized)",
            CausalPayload::NoteTransfer { .. } => "NoteTransfer(NoteID)",
            CausalPayload::TreeRollover { .. } => "TreeRollover(XMSS)",
            CausalPayload::ColdRootRecovery { .. } => "ColdRootRecovery(FIPS205)",
        }
    }
}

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

pub fn antispam_hash(cell_id: &Hash512, spam_nonce: u64) -> [u8; 32] {
    let mut s = Sponge::shake256();
    s.absorb(b"VC-ANTISPAM-V5");
    s.absorb(&cell_id.0);
    s.absorb(&spam_nonce.to_le_bytes());
    s.squeeze_array::<32>()
}

pub fn verify_antispam(cell_id: &Hash512, spam_nonce: u64, min_bits: u32) -> bool {
    if min_bits == 0 {
        return true;
    }
    leading_zero_bits(&antispam_hash(cell_id, spam_nonce)) >= min_bits
}

pub fn solve_antispam(cell_id: &Hash512, min_bits: u32) -> u64 {
    let mut nonce = 0u64;
    while !verify_antispam(cell_id, nonce, min_bits) {
        nonce += 1;
    }
    nonce
}

/// A single Causal Cell in Vibecoded Chain v0.5 (XMSS Account Tree signature, zero `next_wots_pk`).
#[derive(Clone, Debug)]
pub struct CausalCell {
    pub network_id: Hash256,
    pub cell_id: Hash512,
    pub past_cone: Vec<Hash512>,
    pub continuum_id: Hash512,
    pub epoch: u64,
    pub tree_epoch: u64,
    pub payload: CausalPayload,
    pub account_sig: XmssAccountSig,
    pub spam_nonce: u64,
}

impl CausalCell {
    /// Computes the canonical 256-bit signing digest covering EVERY byte of the cell except
    /// `account_sig` (`randomizer`, `wots_sig`, `auth_path` — all bound into `cell_id`) and `spam_nonce`.
    pub fn compute_signing_digest(
        network_id: &Hash256,
        past_cone: &[Hash512],
        continuum_id: &Hash512,
        epoch: u64,
        tree_epoch: u64,
        leaf_idx: u32,
        payload_digest: &Hash512,
    ) -> Hash256 {
        let mut parent_bytes = Vec::with_capacity(4 + past_cone.len() * 64);
        parent_bytes.extend_from_slice(&(past_cone.len() as u32).to_le_bytes());
        for p in past_cone {
            parent_bytes.extend_from_slice(&p.0);
        }
        Hash256::domain(
            b"VC-CAUSAL-CELL-SIGN-V5",
            &[
                &network_id.0,
                &parent_bytes,
                &continuum_id.0,
                &epoch.to_le_bytes(),
                &tree_epoch.to_le_bytes(),
                &leaf_idx.to_le_bytes(),
                &payload_digest.0,
            ],
        )
    }

    /// Computes canonical 512-bit `cell_id` binding `signing_digest` AND full `account_sig`.
    /// Covers 100% of every byte of the cell except `spam_nonce`.
    pub fn compute_cell_id(signing_digest: &Hash256, account_sig: &XmssAccountSig) -> Hash512 {
        Hash512::domain(
            b"VC-CAUSAL-CELL-ID-V5",
            &[&signing_digest.0, &account_sig.canonical_bytes()],
        )
    }

    pub fn signing_digest(&self) -> Hash256 {
        Self::compute_signing_digest(
            &self.network_id,
            &self.past_cone,
            &self.continuum_id,
            self.epoch,
            self.tree_epoch,
            self.account_sig.leaf_idx,
            &self.payload.digest(),
        )
    }

    pub fn stamp_antispam(&mut self, min_bits: u32) {
        self.spam_nonce = solve_antispam(&self.cell_id, min_bits);
    }

    /// Canonical cold-root authorization message binding `network_id`, `continuum_id`, `epoch`,
    /// `tree_epoch`, and the full target `XmssAccountRoot`.
    pub fn cold_root_message(
        network_id: &Hash256,
        continuum_id: &Hash512,
        epoch: u64,
        target_tree_epoch: u64,
        target_root: &XmssAccountRoot,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"VC-COLD-ROOT-AUTH-V5");
        out.extend_from_slice(&network_id.0);
        out.extend_from_slice(&continuum_id.0);
        out.extend_from_slice(&epoch.to_le_bytes());
        out.extend_from_slice(&target_tree_epoch.to_le_bytes());
        append_xmss_root(&mut out, target_root);
        out
    }
}

/// Personal Validator Batch Header (v0.5 Milestone 5).
///
/// Specification:
/// - Each validator signs its OWN personal batch of `1..=64` validated, lock-held cells:
///   `(network_id, validator_set_version, validator_id, batch_seq, merkle_root, count,
///     attested_unix_ms, info_note_state_root)`.
/// - Single-cell batch (`count = 1`, `merkle_siblings = []`) replaces per-cell `SectorAttestation`
///   with one unified format.
/// - A cell is final once included in signed batches of `>= quorum_threshold` distinct validators.
/// - `info_note_state_root` is strictly informational (comparable only across identical frontiers).
pub const MAX_BATCH_CELLS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorBatchHeader {
    pub network_id: Hash256,
    pub validator_set_version: u32,
    pub validator_id: u16,
    pub batch_seq: u64,
    pub merkle_root: Hash256,
    pub count: u32,
    /// Informational UNIX millisecond reception timestamp signed by validator.
    pub attested_unix_ms: u64,
    /// Informational incremental `note_state_root` snapshot at batch signing time.
    pub info_note_state_root: Hash256,
}

impl ValidatorBatchHeader {
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(144);
        msg.extend_from_slice(b"VC-PERSONAL-BATCH-V5");
        msg.extend_from_slice(&self.network_id.0);
        msg.extend_from_slice(&self.validator_set_version.to_le_bytes());
        msg.extend_from_slice(&self.validator_id.to_le_bytes());
        msg.extend_from_slice(&self.batch_seq.to_le_bytes());
        msg.extend_from_slice(&self.merkle_root.0);
        msg.extend_from_slice(&self.count.to_le_bytes());
        msg.extend_from_slice(&self.attested_unix_ms.to_le_bytes());
        msg.extend_from_slice(&self.info_note_state_root.0);
        msg
    }
}

/// One FIPS 205 `SLH-DSA-SHAKE-128f` signature covering a validator's entire personal batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorBatchSig {
    pub header: ValidatorBatchHeader,
    pub slh_sig: SlhSignature,
}

#[inline]
pub fn batch_leaf_hash(cell_id: &Hash512) -> Hash256 {
    Hash256::domain(b"VC-BATCH-LEAF-V5", &[&cell_id.0])
}

#[inline]
fn batch_empty_leaf_hash() -> Hash256 {
    Hash256::domain(b"VC-BATCH-EMPTY-V5", &[])
}

#[inline]
fn batch_node_hash(left: &Hash256, right: &Hash256) -> Hash256 {
    Hash256::domain(b"VC-BATCH-NODE-V5", &[&left.0, &right.0])
}

/// Required Merkle depth for a personal batch of `count` cells (`0` when `count == 1`).
pub fn batch_merkle_depth(count: u32) -> usize {
    if count <= 1 {
        0
    } else {
        (count.next_power_of_two().trailing_zeros()) as usize
    }
}

/// Builds a deterministic personal batch Merkle tree over `1..=64` cell IDs.
/// Returns `(merkle_root, per_leaf_sibling_paths)`.
pub fn build_personal_batch_merkle(cell_ids: &[Hash512]) -> (Hash256, Vec<Vec<Hash256>>) {
    assert!(!cell_ids.is_empty() && cell_ids.len() <= MAX_BATCH_CELLS);
    let count = cell_ids.len();
    if count == 1 {
        return (batch_leaf_hash(&cell_ids[0]), vec![Vec::new()]);
    }
    let m = count.next_power_of_two();
    let depth = m.trailing_zeros() as usize;
    let empty = batch_empty_leaf_hash();
    let mut nodes = vec![Hash256::ZERO; 2 * m];
    for i in 0..m {
        nodes[m + i] = if i < count {
            batch_leaf_hash(&cell_ids[i])
        } else {
            empty
        };
    }
    for i in (1..m).rev() {
        nodes[i] = batch_node_hash(&nodes[2 * i], &nodes[2 * i + 1]);
    }
    let mut paths = Vec::with_capacity(count);
    for idx in 0..count {
        let mut sibs = Vec::with_capacity(depth);
        let mut pos = m + idx;
        for _ in 0..depth {
            sibs.push(nodes[pos ^ 1]);
            pos >>= 1;
        }
        paths.push(sibs);
    }
    (nodes[1], paths)
}

/// Unified validator attestation proof: proves `cell_id` belongs to a validator's signed personal batch!
/// For single-cell batches (`count == 1`), `leaf_index = 0` and `merkle_siblings` is empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchInclusionProof {
    pub cell_id: Hash512,
    pub leaf_index: u32,
    pub merkle_siblings: Vec<Hash256>,
    pub batch: ValidatorBatchSig,
}

impl BatchInclusionProof {
    pub fn sector_id(&self) -> u16 {
        self.batch.header.validator_id
    }

    /// Verifies that `(cell_id, leaf_index, merkle_siblings)` hashes to `batch.header.merkle_root`.
    pub fn verify_merkle_inclusion(&self) -> bool {
        let count = self.batch.header.count;
        if count == 0 || (count as usize) > MAX_BATCH_CELLS || self.leaf_index >= count {
            return false;
        }
        if self.merkle_siblings.len() != batch_merkle_depth(count) {
            return false;
        }
        let mut cur = batch_leaf_hash(&self.cell_id);
        let mut idx = self.leaf_index;
        for sib in &self.merkle_siblings {
            cur = if (idx & 1) == 0 {
                batch_node_hash(&cur, sib)
            } else {
                batch_node_hash(sib, &cur)
            };
            idx >>= 1;
        }
        cur == self.batch.header.merkle_root
    }
}

/// Type alias preserving clean naming for single-format unified attestations.
pub type SectorAttestation = BatchInclusionProof;

/// Persistent Finality Proof: `>= quorum_threshold` distinct valid personal batch inclusion proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCert {
    pub cell_id: Hash512,
    pub attestations: Vec<BatchInclusionProof>,
}
