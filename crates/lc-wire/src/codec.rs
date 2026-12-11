//! Pure-Binary Canonical Wire Codec v0.5 — FIPS 205 `SLH-DSA-SHAKE-128f` & XMSS Account Cells.
//!
//! Hardening:
//! - Strictly enforces canonical booleans (`0 | 1`), canonical `Fp < GOLDILOCKS_MODULUS`,
//!   exact 17,088-byte `SLH-DSA-SHAKE-128f` signatures, valid XMSS heights (`5..=12`), and zero
//!   trailing bytes.

use lc_lattice::cell::{
    BatchInclusionProof, CausalCell, CausalPayload, MAX_BATCH_CELLS, NoteOutput, QuorumCert,
    SectorAttestation, ValidatorBatchHeader, ValidatorBatchSig,
};
use lc_minicrypt::field::{Fp, GOLDILOCKS_MODULUS};
use lc_minicrypt::keccak::{Hash256, Hash512};
use lc_minicrypt::slh_dsa::{
    N, SLH_PK_BYTES, SLH_SIG_BYTES, SlhPublicKey, SlhSignature, WOTS_LEN, XmssAccountRoot,
    XmssAccountSig,
};

const MAX_ITEMS: usize = 4096;
const MAX_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard public wire limit
/// Fixed plaintext bucket size for headerless Dark OTP packets (240B plaintext + 16B Poly1305 tag = 256B).
pub const DARK_BUCKET_PLAIN_LEN: usize = 240;
/// Fixed wire frame size for Dark Plane packets: strictly 256 bytes, ZERO plaintext fields.
pub const DARK_BUCKET_WIRE_LEN: usize = DARK_BUCKET_PLAIN_LEN + 16; // 256 bytes

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecError {
    UnexpectedEof,
    LengthLimitExceeded,
    InvalidTag(u8),
    InvalidUtf8,
    TrailingBytes,
    InvalidSlhSigLength,
    InvalidXmssHeight,
    DarkPayloadTooLarge,
    NonCanonicalValue,
}

pub struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_fp(&mut self, v: Fp) {
        self.write_u64(v.as_u64());
    }

    pub fn write_fixed<const L: usize>(&mut self, arr: &[u8; L]) {
        self.buf.extend_from_slice(arr);
    }

    pub fn write_bytes(&mut self, b: &[u8]) {
        self.write_u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }

    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }
}

pub struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn finish(self) -> Result<(), CodecError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.pos.checked_add(n).is_none_or(|end| end > self.buf.len()) {
            return Err(CodecError::UnexpectedEof);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, CodecError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CodecError::NonCanonicalValue),
        }
    }

    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn read_u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn read_fp(&mut self) -> Result<Fp, CodecError> {
        let raw = self.read_u64()?;
        if raw >= GOLDILOCKS_MODULUS {
            return Err(CodecError::NonCanonicalValue);
        }
        Ok(Fp(raw))
    }

    pub fn read_fixed<const L: usize>(&mut self) -> Result<[u8; L], CodecError> {
        Ok(self.take(L)?.try_into().unwrap())
    }

    pub fn read_bytes(&mut self) -> Result<Vec<u8>, CodecError> {
        let len = self.read_u32()? as usize;
        if len > MAX_BYTES {
            return Err(CodecError::LengthLimitExceeded);
        }
        Ok(self.take(len)?.to_vec())
    }

    pub fn read_str(&mut self) -> Result<String, CodecError> {
        let b = self.read_bytes()?;
        String::from_utf8(b).map_err(|_| CodecError::InvalidUtf8)
    }

    fn read_count(&mut self) -> Result<usize, CodecError> {
        let n = self.read_u32()? as usize;
        if n > MAX_ITEMS {
            return Err(CodecError::LengthLimitExceeded);
        }
        Ok(n)
    }
}

pub fn encode_slh_pk(w: &mut BinWriter, pk: &SlhPublicKey) {
    w.write_fixed(&pk.to_bytes());
}

pub fn decode_slh_pk(r: &mut BinReader<'_>) -> Result<SlhPublicKey, CodecError> {
    let raw = r.read_fixed::<SLH_PK_BYTES>()?;
    Ok(SlhPublicKey::from_bytes(&raw))
}

pub fn encode_slh_sig(w: &mut BinWriter, sig: &SlhSignature) {
    debug_assert_eq!(sig.0.len(), SLH_SIG_BYTES);
    w.write_bytes(&sig.0);
}

pub fn decode_slh_sig(r: &mut BinReader<'_>) -> Result<SlhSignature, CodecError> {
    let bytes = r.read_bytes()?;
    if bytes.len() != SLH_SIG_BYTES {
        return Err(CodecError::InvalidSlhSigLength);
    }
    Ok(SlhSignature(bytes))
}

pub fn encode_xmss_root(w: &mut BinWriter, root: &XmssAccountRoot) {
    w.write_fixed(&root.pk_seed);
    w.write_fixed(&root.root);
    w.write_u8(root.height);
}

pub fn decode_xmss_root(r: &mut BinReader<'_>) -> Result<XmssAccountRoot, CodecError> {
    let pk_seed = r.read_fixed::<N>()?;
    let root = r.read_fixed::<N>()?;
    let height = r.read_u8()?;
    if !XmssAccountRoot::is_valid_height(height) {
        return Err(CodecError::InvalidXmssHeight);
    }
    Ok(XmssAccountRoot {
        pk_seed,
        root,
        height,
    })
}

fn encode_xmss_sig(w: &mut BinWriter, sig: &XmssAccountSig) {
    w.write_u32(sig.leaf_idx);
    w.write_fixed(&sig.randomizer);
    for c in &sig.wots_sig {
        w.write_fixed(c);
    }
    w.write_u32(sig.auth_path.len() as u32);
    for s in &sig.auth_path {
        w.write_fixed(s);
    }
}

fn decode_xmss_sig(r: &mut BinReader<'_>) -> Result<XmssAccountSig, CodecError> {
    let leaf_idx = r.read_u32()?;
    let randomizer = r.read_fixed::<N>()?;
    let mut wots_sig = [[0u8; N]; WOTS_LEN];
    for slot in &mut wots_sig {
        *slot = r.read_fixed::<N>()?;
    }
    let path_len = r.read_count()?;
    if path_len > 16 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut auth_path = Vec::with_capacity(path_len);
    for _ in 0..path_len {
        auth_path.push(r.read_fixed::<N>()?);
    }
    Ok(XmssAccountSig {
        leaf_idx,
        randomizer,
        wots_sig,
        auth_path,
    })
}

fn encode_payload(w: &mut BinWriter, p: &CausalPayload) {
    match p {
        CausalPayload::ContinuumGenesis {
            label,
            cold_pk,
            initial_root,
            cold_sig,
        } => {
            w.write_u8(1);
            w.write_str(label);
            encode_slh_pk(w, cold_pk);
            encode_xmss_root(w, initial_root);
            encode_slh_sig(w, cold_sig);
        }
        CausalPayload::CausalSeal {
            content_hash,
            context_tag,
        } => {
            w.write_u8(5);
            w.write_fixed(&content_hash.0);
            w.write_fixed(&context_tag.0);
        }
        CausalPayload::ColdRootRecovery { new_root, cold_sig } => {
            w.write_u8(6);
            encode_xmss_root(w, new_root);
            encode_slh_sig(w, cold_sig);
        }
        CausalPayload::NoteMint { output } => {
            w.write_u8(7);
            w.write_fixed(&output.commitment.0);
            w.write_u64(output.public_value);
        }
        CausalPayload::NoteTransfer {
            input_note_id,
            input_value,
            input_salt,
            outputs,
        } => {
            w.write_u8(8);
            w.write_fixed(&input_note_id.0);
            w.write_u64(*input_value);
            w.write_fixed(input_salt);
            w.write_u32(outputs.len() as u32);
            for o in outputs {
                w.write_fixed(&o.commitment.0);
                w.write_u64(o.public_value);
            }
        }
        CausalPayload::TreeRollover { new_root } => {
            w.write_u8(9);
            encode_xmss_root(w, new_root);
        }
    }
}

fn decode_payload(r: &mut BinReader<'_>) -> Result<CausalPayload, CodecError> {
    match r.read_u8()? {
        1 => {
            let label = r.read_str()?;
            if label.len() > lc_lattice::consensus::MAX_CONTINUUM_LABEL_LEN {
                return Err(CodecError::LengthLimitExceeded);
            }
            Ok(CausalPayload::ContinuumGenesis {
                label,
                cold_pk: decode_slh_pk(r)?,
                initial_root: decode_xmss_root(r)?,
                cold_sig: decode_slh_sig(r)?,
            })
        }
        5 => Ok(CausalPayload::CausalSeal {
            content_hash: Hash512(r.read_fixed::<64>()?),
            context_tag: Hash256(r.read_fixed::<32>()?),
        }),
        6 => Ok(CausalPayload::ColdRootRecovery {
            new_root: decode_xmss_root(r)?,
            cold_sig: decode_slh_sig(r)?,
        }),
        7 => Ok(CausalPayload::NoteMint {
            output: NoteOutput {
                commitment: Hash512(r.read_fixed::<64>()?),
                public_value: r.read_u64()?,
            },
        }),
        8 => {
            let input_note_id = Hash512(r.read_fixed::<64>()?);
            let input_value = r.read_u64()?;
            let input_salt = r.read_fixed::<32>()?;
            let n = r.read_count()?;
            if n > 16 {
                return Err(CodecError::LengthLimitExceeded);
            }
            let mut outputs = Vec::with_capacity(n);
            for _ in 0..n {
                outputs.push(NoteOutput {
                    commitment: Hash512(r.read_fixed::<64>()?),
                    public_value: r.read_u64()?,
                });
            }
            Ok(CausalPayload::NoteTransfer {
                input_note_id,
                input_value,
                input_salt,
                outputs,
            })
        }
        9 => Ok(CausalPayload::TreeRollover {
            new_root: decode_xmss_root(r)?,
        }),
        t => Err(CodecError::InvalidTag(t)),
    }
}

pub fn encode_cell(cell: &CausalCell) -> Vec<u8> {
    let mut w = BinWriter::new();
    encode_cell_into(&mut w, cell);
    w.into_bytes()
}

pub fn encode_cell_into(w: &mut BinWriter, cell: &CausalCell) {
    w.write_fixed(&cell.network_id.0);
    w.write_fixed(&cell.cell_id.0);
    w.write_u32(cell.past_cone.len() as u32);
    for p in &cell.past_cone {
        w.write_fixed(&p.0);
    }
    w.write_fixed(&cell.continuum_id.0);
    w.write_u64(cell.epoch);
    w.write_u64(cell.tree_epoch);
    encode_payload(w, &cell.payload);
    encode_xmss_sig(w, &cell.account_sig);
    w.write_u64(cell.spam_nonce);
}

pub fn decode_cell(bytes: &[u8]) -> Result<CausalCell, CodecError> {
    let mut r = BinReader::new(bytes);
    let c = decode_cell_from(&mut r)?;
    r.finish()?;
    Ok(c)
}

pub fn decode_cell_from(r: &mut BinReader<'_>) -> Result<CausalCell, CodecError> {
    let network_id = Hash256(r.read_fixed::<32>()?);
    let cell_id = Hash512(r.read_fixed::<64>()?);
    let pn = r.read_count()?;
    if pn > 64 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut past_cone = Vec::with_capacity(pn);
    for _ in 0..pn {
        past_cone.push(Hash512(r.read_fixed::<64>()?));
    }
    let continuum_id = Hash512(r.read_fixed::<64>()?);
    let epoch = r.read_u64()?;
    let tree_epoch = r.read_u64()?;
    let payload = decode_payload(r)?;
    let account_sig = decode_xmss_sig(r)?;
    let spam_nonce = r.read_u64()?;
    Ok(CausalCell {
        network_id,
        cell_id,
        past_cone,
        continuum_id,
        epoch,
        tree_epoch,
        payload,
        account_sig,
        spam_nonce,
    })
}

pub fn encode_batch_sig_into(w: &mut BinWriter, b: &ValidatorBatchSig) {
    let h = &b.header;
    w.write_fixed(&h.network_id.0);
    w.write_u32(h.validator_set_version);
    w.write_u16(h.validator_id);
    w.write_u64(h.batch_seq);
    w.write_fixed(&h.merkle_root.0);
    w.write_u32(h.count);
    w.write_u64(h.attested_unix_ms);
    w.write_fixed(&h.info_note_state_root.0);
    encode_slh_sig(w, &b.slh_sig);
}

pub fn decode_batch_sig_from(r: &mut BinReader<'_>) -> Result<ValidatorBatchSig, CodecError> {
    let network_id = Hash256(r.read_fixed::<32>()?);
    let validator_set_version = r.read_u32()?;
    let validator_id = r.read_u16()?;
    let batch_seq = r.read_u64()?;
    let merkle_root = Hash256(r.read_fixed::<32>()?);
    let count = r.read_u32()?;
    if count == 0 || (count as usize) > MAX_BATCH_CELLS {
        return Err(CodecError::LengthLimitExceeded);
    }
    let attested_unix_ms = r.read_u64()?;
    let info_note_state_root = Hash256(r.read_fixed::<32>()?);
    let slh_sig = decode_slh_sig(r)?;
    Ok(ValidatorBatchSig {
        header: ValidatorBatchHeader {
            network_id,
            validator_set_version,
            validator_id,
            batch_seq,
            merkle_root,
            count,
            attested_unix_ms,
            info_note_state_root,
        },
        slh_sig,
    })
}

pub fn encode_attestation_into(w: &mut BinWriter, att: &SectorAttestation) {
    w.write_fixed(&att.cell_id.0);
    w.write_u32(att.leaf_index);
    w.write_u32(att.merkle_siblings.len() as u32);
    for s in &att.merkle_siblings {
        w.write_fixed(&s.0);
    }
    encode_batch_sig_into(w, &att.batch);
}

pub fn decode_attestation_from(r: &mut BinReader<'_>) -> Result<SectorAttestation, CodecError> {
    let cell_id = Hash512(r.read_fixed::<64>()?);
    let leaf_index = r.read_u32()?;
    let n_sibs = r.read_count()?;
    if n_sibs > 16 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut merkle_siblings = Vec::with_capacity(n_sibs);
    for _ in 0..n_sibs {
        merkle_siblings.push(Hash256(r.read_fixed::<32>()?));
    }
    let batch = decode_batch_sig_from(r)?;
    Ok(BatchInclusionProof {
        cell_id,
        leaf_index,
        merkle_siblings,
        batch,
    })
}

pub fn encode_quorum_cert_into(w: &mut BinWriter, cert: &QuorumCert) {
    w.write_fixed(&cert.cell_id.0);
    w.write_u32(cert.attestations.len() as u32);
    for a in &cert.attestations {
        encode_attestation_into(w, a);
    }
}

pub fn decode_quorum_cert_from(r: &mut BinReader<'_>) -> Result<QuorumCert, CodecError> {
    let cell_id = Hash512(r.read_fixed::<64>()?);
    let n = r.read_count()?;
    if n > 64 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut attestations = Vec::with_capacity(n);
    for _ in 0..n {
        attestations.push(decode_attestation_from(r)?);
    }
    Ok(QuorumCert {
        cell_id,
        attestations,
    })
}

pub fn encode_finalized_entry(cell: &CausalCell, cert: &QuorumCert) -> Vec<u8> {
    let mut w = BinWriter::new();
    encode_cell_into(&mut w, cell);
    encode_quorum_cert_into(&mut w, cert);
    w.into_bytes()
}

pub fn decode_finalized_entry(bytes: &[u8]) -> Result<(CausalCell, QuorumCert), CodecError> {
    let mut r = BinReader::new(bytes);
    let cell = decode_cell_from(&mut r)?;
    let cert = decode_quorum_cert_from(&mut r)?;
    r.finish()?;
    Ok((cell, cert))
}

/// Plane 1 — Self-Authenticating Public Minicrypt Messages (ZERO OTP bytes consumed).
#[derive(Clone, Debug)]
pub enum PublicWireMessage {
    StatusReq,
    StatusResp {
        network_id: Hash256,
        sector_id: u16,
        sector_name: String,
        cell_count: u64,
        finalized_count: u64,
        /// At most 32 sorted frontier tips (capped so `StatusResp` NEVER blows wire decode limits — `N7`).
        frontier: Vec<Hash512>,
        /// Total number of frontier tips on this node (even when > 32).
        frontier_total_count: u64,
        /// Full 256-bit digest over ALL sorted frontier tips (detects divergence past 32 tips!).
        frontier_digest: Hash256,
        note_state_root: Hash256,
        sector_pk: SlhPublicKey,
    },
    SubmitCell(CausalCell),
    SubmitAck {
        accepted: bool,
        reason: String,
        attestation: Option<SectorAttestation>,
    },
    GossipCell(CausalCell),
    GossipAttestation(SectorAttestation),
    SyncReq {
        known_count: u64,
    },
    SyncResp {
        entries: Vec<(CausalCell, QuorumCert)>,
    },
    DryRunReq(CausalCell),
    DryRunResp {
        ok: bool,
        reason: String,
    },
    GetCellReq(Hash512),
    GetCellResp(Option<CausalCell>),
    /// v0.5.1 ID-set reconciliation sync (C1 / H3): paginate peer's topological `cell_order` IDs.
    SyncIdsReq {
        offset: u64,
        limit: u32,
    },
    SyncIdsResp {
        total_finalized: u64,
        cell_ids: Vec<Hash512>,
    },
    /// v0.5.1 Byte-budgeted batch fetch of finalized `(CausalCell, QuorumCert)` entries by ID.
    SyncFetchBatchReq {
        cell_ids: Vec<Hash512>,
    },
    SyncFetchBatchResp {
        entries: Vec<(CausalCell, QuorumCert)>,
    },
    /// v0.5.2 On-chain continuum state query (`W1`: enables ColdRootRecovery after backup restore!).
    ContinuumStatusReq(Hash512),
    ContinuumStatusResp {
        exists: bool,
        expected_epoch: u64,
        tree_epoch: u64,
        last_finalized_leaf: Option<u32>,
    },
}

pub fn encode_public_msg(msg: &PublicWireMessage) -> Vec<u8> {
    let mut w = BinWriter::new();
    match msg {
        PublicWireMessage::StatusReq => w.write_u8(1),
        PublicWireMessage::StatusResp {
            network_id,
            sector_id,
            sector_name,
            cell_count,
            finalized_count,
            frontier,
            frontier_total_count,
            frontier_digest,
            note_state_root,
            sector_pk,
        } => {
            w.write_u8(2);
            w.write_fixed(&network_id.0);
            w.write_u16(*sector_id);
            w.write_str(sector_name);
            w.write_u64(*cell_count);
            w.write_u64(*finalized_count);
            w.write_u32(frontier.len() as u32);
            for f in frontier {
                w.write_fixed(&f.0);
            }
            w.write_u64(*frontier_total_count);
            w.write_fixed(&frontier_digest.0);
            w.write_fixed(&note_state_root.0);
            encode_slh_pk(&mut w, sector_pk);
        }
        PublicWireMessage::SubmitCell(cell) => {
            w.write_u8(3);
            encode_cell_into(&mut w, cell);
        }
        PublicWireMessage::SubmitAck {
            accepted,
            reason,
            attestation,
        } => {
            w.write_u8(4);
            w.write_bool(*accepted);
            w.write_str(reason);
            match attestation {
                Some(a) => {
                    w.write_bool(true);
                    encode_attestation_into(&mut w, a);
                }
                None => w.write_bool(false),
            }
        }
        PublicWireMessage::SyncReq { known_count } => {
            w.write_u8(5);
            w.write_u64(*known_count);
        }
        PublicWireMessage::SyncResp { entries } => {
            w.write_u8(6);
            w.write_u32(entries.len() as u32);
            for (c, qc) in entries {
                encode_cell_into(&mut w, c);
                encode_quorum_cert_into(&mut w, qc);
            }
        }
        PublicWireMessage::GossipCell(cell) => {
            w.write_u8(7);
            encode_cell_into(&mut w, cell);
        }
        PublicWireMessage::GossipAttestation(att) => {
            w.write_u8(8);
            encode_attestation_into(&mut w, att);
        }
        PublicWireMessage::DryRunReq(cell) => {
            w.write_u8(9);
            encode_cell_into(&mut w, cell);
        }
        PublicWireMessage::DryRunResp { ok, reason } => {
            w.write_u8(10);
            w.write_bool(*ok);
            w.write_str(reason);
        }
        PublicWireMessage::GetCellReq(id) => {
            w.write_u8(11);
            w.write_fixed(&id.0);
        }
        PublicWireMessage::GetCellResp(opt) => {
            w.write_u8(12);
            match opt {
                Some(c) => {
                    w.write_bool(true);
                    encode_cell_into(&mut w, c);
                }
                None => w.write_bool(false),
            }
        }
        PublicWireMessage::SyncIdsReq { offset, limit } => {
            w.write_u8(13);
            w.write_u64(*offset);
            w.write_u32(*limit);
        }
        PublicWireMessage::SyncIdsResp {
            total_finalized,
            cell_ids,
        } => {
            w.write_u8(14);
            w.write_u64(*total_finalized);
            w.write_u32(cell_ids.len() as u32);
            for id in cell_ids {
                w.write_fixed(&id.0);
            }
        }
        PublicWireMessage::SyncFetchBatchReq { cell_ids } => {
            w.write_u8(15);
            w.write_u32(cell_ids.len() as u32);
            for id in cell_ids {
                w.write_fixed(&id.0);
            }
        }
        PublicWireMessage::SyncFetchBatchResp { entries } => {
            w.write_u8(16);
            w.write_u32(entries.len() as u32);
            for (c, qc) in entries {
                encode_cell_into(&mut w, c);
                encode_quorum_cert_into(&mut w, qc);
            }
        }
        PublicWireMessage::ContinuumStatusReq(cid) => {
            w.write_u8(17);
            w.write_fixed(&cid.0);
        }
        PublicWireMessage::ContinuumStatusResp {
            exists,
            expected_epoch,
            tree_epoch,
            last_finalized_leaf,
        } => {
            w.write_u8(18);
            w.write_bool(*exists);
            w.write_u64(*expected_epoch);
            w.write_u64(*tree_epoch);
            match last_finalized_leaf {
                Some(l) => {
                    w.write_bool(true);
                    w.write_u32(*l);
                }
                None => w.write_bool(false),
            }
        }
    }
    w.into_bytes()
}

pub fn decode_public_msg(bytes: &[u8]) -> Result<PublicWireMessage, CodecError> {
    let mut r = BinReader::new(bytes);
    let msg = match r.read_u8()? {
        1 => PublicWireMessage::StatusReq,
        2 => {
            let network_id = Hash256(r.read_fixed::<32>()?);
            let sector_id = r.read_u16()?;
            let sector_name = r.read_str()?;
            let cell_count = r.read_u64()?;
            let finalized_count = r.read_u64()?;
            let fn_cnt = r.read_count()?;
            if fn_cnt > 64 {
                return Err(CodecError::LengthLimitExceeded);
            }
            let mut frontier = Vec::with_capacity(fn_cnt.min(r.remaining() / 64));
            for _ in 0..fn_cnt {
                frontier.push(Hash512(r.read_fixed::<64>()?));
            }
            let frontier_total_count = r.read_u64()?;
            let frontier_digest = Hash256(r.read_fixed::<32>()?);
            let note_state_root = Hash256(r.read_fixed::<32>()?);
            let sector_pk = decode_slh_pk(&mut r)?;
            PublicWireMessage::StatusResp {
                network_id,
                sector_id,
                sector_name,
                cell_count,
                finalized_count,
                frontier,
                frontier_total_count,
                frontier_digest,
                note_state_root,
                sector_pk,
            }
        }
        3 => PublicWireMessage::SubmitCell(decode_cell_from(&mut r)?),
        4 => {
            let accepted = r.read_bool()?;
            let reason = r.read_str()?;
            let attestation = if r.read_bool()? {
                Some(decode_attestation_from(&mut r)?)
            } else {
                None
            };
            PublicWireMessage::SubmitAck {
                accepted,
                reason,
                attestation,
            }
        }
        5 => PublicWireMessage::SyncReq {
            known_count: r.read_u64()?,
        },
        6 => {
            let n = r.read_count()?;
            let mut entries = Vec::with_capacity(n.min(r.remaining() / 256));
            for _ in 0..n {
                let c = decode_cell_from(&mut r)?;
                let qc = decode_quorum_cert_from(&mut r)?;
                entries.push((c, qc));
            }
            PublicWireMessage::SyncResp { entries }
        }
        7 => PublicWireMessage::GossipCell(decode_cell_from(&mut r)?),
        8 => PublicWireMessage::GossipAttestation(decode_attestation_from(&mut r)?),
        9 => PublicWireMessage::DryRunReq(decode_cell_from(&mut r)?),
        10 => PublicWireMessage::DryRunResp {
            ok: r.read_bool()?,
            reason: r.read_str()?,
        },
        11 => PublicWireMessage::GetCellReq(Hash512(r.read_fixed::<64>()?)),
        12 => {
            let opt = if r.read_bool()? {
                Some(decode_cell_from(&mut r)?)
            } else {
                None
            };
            PublicWireMessage::GetCellResp(opt)
        }
        13 => PublicWireMessage::SyncIdsReq {
            offset: r.read_u64()?,
            limit: r.read_u32()?,
        },
        14 => {
            let total_finalized = r.read_u64()?;
            let n = r.read_count()?;
            let mut cell_ids = Vec::with_capacity(n.min(r.remaining() / 64));
            for _ in 0..n {
                cell_ids.push(Hash512(r.read_fixed::<64>()?));
            }
            PublicWireMessage::SyncIdsResp {
                total_finalized,
                cell_ids,
            }
        }
        15 => {
            let n = r.read_count()?;
            if n > 256 {
                return Err(CodecError::LengthLimitExceeded);
            }
            let mut cell_ids = Vec::with_capacity(n.min(r.remaining() / 64));
            for _ in 0..n {
                cell_ids.push(Hash512(r.read_fixed::<64>()?));
            }
            PublicWireMessage::SyncFetchBatchReq { cell_ids }
        }
        16 => {
            let n = r.read_count()?;
            if n > 64 {
                return Err(CodecError::LengthLimitExceeded);
            }
            let mut entries = Vec::with_capacity(n.min(r.remaining() / 256));
            for _ in 0..n {
                let c = decode_cell_from(&mut r)?;
                let qc = decode_quorum_cert_from(&mut r)?;
                entries.push((c, qc));
            }
            PublicWireMessage::SyncFetchBatchResp { entries }
        }
        17 => PublicWireMessage::ContinuumStatusReq(Hash512(r.read_fixed::<64>()?)),
        18 => {
            let exists = r.read_bool()?;
            let expected_epoch = r.read_u64()?;
            let tree_epoch = r.read_u64()?;
            let last_finalized_leaf = if r.read_bool()? {
                Some(r.read_u32()?)
            } else {
                None
            };
            PublicWireMessage::ContinuumStatusResp {
                exists,
                expected_epoch,
                tree_epoch,
                last_finalized_leaf,
            }
        }
        t => return Err(CodecError::InvalidTag(t)),
    };
    r.finish()?;
    Ok(msg)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DarkWireMessage {
    MpcShareStore {
        session_id: u64,
        party_id: u16,
        share_val: Fp,
    },
    MpcSharePull { session_id: u64 },
    /// Reply cryptographically bound to the caller's exact request OTP slot `req_seq` (M8).
    MpcShareReply {
        req_seq: u64,
        session_id: u64,
        party_id: u16,
        share_val: Option<Fp>,
    },
    DarkDeadDrop { drop_id: u64, payload: Vec<u8> },
    /// Reply cryptographically bound to the caller's exact request OTP slot `req_seq` (M8).
    DarkAck { req_seq: u64, ok: bool, code: u16 },
}

pub fn encode_dark_bucket(msg: &DarkWireMessage) -> Result<[u8; DARK_BUCKET_PLAIN_LEN], CodecError> {
    let mut w = BinWriter::new();
    match msg {
        DarkWireMessage::MpcShareStore {
            session_id,
            party_id,
            share_val,
        } => {
            w.write_u8(1);
            w.write_u64(*session_id);
            w.write_u16(*party_id);
            w.write_fp(*share_val);
        }
        DarkWireMessage::MpcSharePull { session_id } => {
            w.write_u8(2);
            w.write_u64(*session_id);
        }
        DarkWireMessage::MpcShareReply {
            req_seq,
            session_id,
            party_id,
            share_val,
        } => {
            w.write_u8(3);
            w.write_u64(*req_seq);
            w.write_u64(*session_id);
            w.write_u16(*party_id);
            match share_val {
                Some(v) => {
                    w.write_bool(true);
                    w.write_fp(*v);
                }
                None => w.write_bool(false),
            }
        }
        DarkWireMessage::DarkDeadDrop { drop_id, payload } => {
            if payload.len() > 200 {
                return Err(CodecError::DarkPayloadTooLarge);
            }
            w.write_u8(4);
            w.write_u64(*drop_id);
            w.write_bytes(payload);
        }
        DarkWireMessage::DarkAck { req_seq, ok, code } => {
            w.write_u8(5);
            w.write_u64(*req_seq);
            w.write_bool(*ok);
            w.write_u16(*code);
        }
    }
    let mut body = w.into_bytes();
    if body.len() > DARK_BUCKET_PLAIN_LEN - 2 {
        lc_minicrypt::entropy::zeroize_bytes(&mut body);
        return Err(CodecError::DarkPayloadTooLarge);
    }
    let mut bucket = [0u8; DARK_BUCKET_PLAIN_LEN];
    bucket[0..2].copy_from_slice(&(body.len() as u16).to_le_bytes());
    bucket[2..2 + body.len()].copy_from_slice(&body);
    lc_minicrypt::entropy::zeroize_bytes(&mut body);
    Ok(bucket)
}

pub fn decode_dark_bucket(bucket: &[u8]) -> Result<DarkWireMessage, CodecError> {
    if bucket.len() != DARK_BUCKET_PLAIN_LEN {
        return Err(CodecError::LengthLimitExceeded);
    }
    let len = u16::from_le_bytes(bucket[0..2].try_into().unwrap()) as usize;
    if len > DARK_BUCKET_PLAIN_LEN - 2 {
        return Err(CodecError::LengthLimitExceeded);
    }
    if bucket[2 + len..].iter().any(|&b| b != 0) {
        return Err(CodecError::NonCanonicalValue);
    }
    let mut r = BinReader::new(&bucket[2..2 + len]);
    let msg = match r.read_u8()? {
        1 => DarkWireMessage::MpcShareStore {
            session_id: r.read_u64()?,
            party_id: r.read_u16()?,
            share_val: r.read_fp()?,
        },
        2 => DarkWireMessage::MpcSharePull {
            session_id: r.read_u64()?,
        },
        3 => {
            let req_seq = r.read_u64()?;
            let session_id = r.read_u64()?;
            let party_id = r.read_u16()?;
            let share_val = if r.read_bool()? {
                Some(r.read_fp()?)
            } else {
                None
            };
            DarkWireMessage::MpcShareReply {
                req_seq,
                session_id,
                party_id,
                share_val,
            }
        }
        4 => {
            let drop_id = r.read_u64()?;
            let payload = r.read_bytes()?;
            if payload.len() > 200 {
                return Err(CodecError::DarkPayloadTooLarge);
            }
            DarkWireMessage::DarkDeadDrop { drop_id, payload }
        }
        5 => DarkWireMessage::DarkAck {
            req_seq: r.read_u64()?,
            ok: r.read_bool()?,
            code: r.read_u16()?,
        },
        t => return Err(CodecError::InvalidTag(t)),
    };
    r.finish()?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lc_minicrypt::entropy::ShakeRng;

    #[test]
    fn codec_rejects_non_canonical_bool_fp_and_bad_slh_len() {
        let bad_bool = [10u8, 2u8, 0, 0, 0, 0];
        assert!(matches!(
            decode_public_msg(&bad_bool),
            Err(CodecError::NonCanonicalValue)
        ));

        let mut bucket = [0u8; DARK_BUCKET_PLAIN_LEN];
        let mut body = Vec::new();
        body.push(1u8);
        body.extend_from_slice(&1u64.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&GOLDILOCKS_MODULUS.to_le_bytes());
        bucket[0..2].copy_from_slice(&(body.len() as u16).to_le_bytes());
        bucket[2..2 + body.len()].copy_from_slice(&body);
        assert_eq!(decode_dark_bucket(&bucket), Err(CodecError::NonCanonicalValue));

        // Bad SLH-DSA signature length (100 != 17,088)
        let mut w = BinWriter::new();
        w.write_bytes(&[0u8; 100]);
        let raw = w.into_bytes();
        let mut r = BinReader::new(&raw);
        assert_eq!(decode_slh_sig(&mut r), Err(CodecError::InvalidSlhSigLength));
    }

    /// Deterministic in-repo codec mutation fuzzer covering deep decode paths
    /// (`SubmitCell` + `XmssAccountSig`, 17 KB `GossipAttestation`, `SyncFetchBatchResp`,
    /// `SyncIdsResp`, and `DarkWireMessage`): random, truncated & bit-mutated inputs MUST NEVER panic.
    #[test]
    fn codec_fuzzer_random_and_mutated_inputs_never_panic() {
        let mut rng = ShakeRng::from_seed(b"vc-codec-fuzzer-v51");
        let fake_cell = CausalCell {
            network_id: Hash256([0x11; 32]),
            cell_id: Hash512([0x22; 64]),
            past_cone: vec![Hash512([0x33; 64])],
            continuum_id: Hash512([0x44; 64]),
            epoch: 7,
            tree_epoch: 0,
            payload: CausalPayload::NoteTransfer {
                input_note_id: Hash512([0x55; 64]),
                input_value: 1000,
                input_salt: [0x66; 32],
                outputs: vec![NoteOutput {
                    commitment: Hash512([0x77; 64]),
                    public_value: 1000,
                }],
            },
            account_sig: XmssAccountSig {
                leaf_idx: 3,
                randomizer: [0x88; N],
                wots_sig: [[0x99; N]; WOTS_LEN],
                auth_path: vec![[0xAA; N]; 10],
            },
            spam_nonce: 42,
        };
        let fake_att = BatchInclusionProof {
            cell_id: fake_cell.cell_id,
            leaf_index: 1,
            merkle_siblings: vec![Hash256([0xBB; 32]); 2],
            batch: ValidatorBatchSig {
                header: ValidatorBatchHeader {
                    network_id: Hash256([0x11; 32]),
                    validator_set_version: 1,
                    validator_id: 2,
                    batch_seq: 9,
                    merkle_root: Hash256([0xCC; 32]),
                    count: 3,
                    attested_unix_ms: 1_700_000_000_000,
                    info_note_state_root: Hash256([0xDD; 32]),
                },
                slh_sig: SlhSignature(vec![0xEE; SLH_SIG_BYTES]),
            },
        };
        let fake_qc = QuorumCert {
            cell_id: fake_cell.cell_id,
            attestations: vec![fake_att.clone()],
        };

        let corpus_pub = vec![
            encode_public_msg(&PublicWireMessage::SubmitCell(fake_cell.clone())),
            encode_public_msg(&PublicWireMessage::GossipAttestation(fake_att)),
            encode_public_msg(&PublicWireMessage::SyncFetchBatchResp {
                entries: vec![(fake_cell, fake_qc)],
            }),
            encode_public_msg(&PublicWireMessage::SyncIdsResp {
                total_finalized: 2,
                cell_ids: vec![Hash512([0x12; 64]), Hash512([0x34; 64])],
            }),
            encode_public_msg(&PublicWireMessage::StatusResp {
                network_id: Hash256([0x11; 32]),
                sector_id: 0,
                sector_name: "Tokyo".into(),
                cell_count: 100,
                finalized_count: 100,
                frontier: vec![Hash512([0x55; 64])],
                frontier_total_count: 5000,
                frontier_digest: Hash256([0x77; 32]),
                note_state_root: Hash256([0x99; 32]),
                sector_pk: SlhPublicKey::from_bytes(&[0x33; 32]),
            }),
            encode_public_msg(&PublicWireMessage::ContinuumStatusResp {
                exists: true,
                expected_epoch: 5,
                tree_epoch: 2,
                last_finalized_leaf: Some(11),
            }),
        ];
        // Verify roundtrip on every corpus seed first!
        for seed in &corpus_pub {
            assert!(decode_public_msg(seed).is_ok());
        }

        let corpus_dark = vec![
            encode_dark_bucket(&DarkWireMessage::MpcShareStore {
                session_id: 42,
                party_id: 2,
                share_val: Fp::new(999_999),
            })
            .unwrap(),
            encode_dark_bucket(&DarkWireMessage::MpcShareReply {
                req_seq: 7,
                session_id: 42,
                party_id: 2,
                share_val: Some(Fp::new(12345)),
            })
            .unwrap(),
            encode_dark_bucket(&DarkWireMessage::DarkAck {
                req_seq: 7,
                ok: true,
                code: 200,
            })
            .unwrap(),
        ];

        for iter in 0..2000usize {
            let len = rng.next_usize(300);
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            let _ = decode_public_msg(&buf);

            // Multi-strategy mutation: single-bit, multi-byte overwrite, boundary u32 lengths,
            // slice deletion, insertion, and truncation on deep public wire messages!
            let mut mp = corpus_pub[iter % corpus_pub.len()].clone();
            match iter % 5 {
                0 => {
                    let idx = rng.next_usize(mp.len());
                    mp[idx] ^= 1u8 << (iter % 8);
                }
                1 => {
                    let start = rng.next_usize(mp.len());
                    let span = (1 + rng.next_usize(16)).min(mp.len() - start);
                    rng.fill_bytes(&mut mp[start..start + span]);
                }
                2 if mp.len() >= 4 => {
                    // Boundary u32 injection (0, 4097, 65536, u32::MAX)
                    let vals = [0u32, 4097, 65536, u32::MAX];
                    let v = vals[(iter / 5) % vals.len()].to_le_bytes();
                    let pos = rng.next_usize(mp.len() - 3);
                    mp[pos..pos + 4].copy_from_slice(&v);
                }
                3 if mp.len() > 8 => {
                    let start = rng.next_usize(mp.len() - 4);
                    let del = 1 + rng.next_usize((mp.len() - start).min(24));
                    mp.drain(start..start + del);
                }
                _ => {
                    let cut = rng.next_usize(mp.len());
                    mp.truncate(cut);
                }
            }
            let _ = decode_public_msg(&mp);

            // Multi-byte mutation on valid dark bucket
            let mut md = corpus_dark[iter % corpus_dark.len()];
            let start = rng.next_usize(md.len());
            let span = (1 + rng.next_usize(8)).min(md.len() - start);
            rng.fill_bytes(&mut md[start..start + span]);
            let _ = decode_dark_bucket(&md);

            // Pure random 240B dark bucket
            let mut rd = [0u8; DARK_BUCKET_PLAIN_LEN];
            rng.fill_bytes(&mut rd);
            let _ = decode_dark_bucket(&rd);
        }
    }
}
