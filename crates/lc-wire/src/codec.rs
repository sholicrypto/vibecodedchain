//! Pure-Binary Canonical Wire Codec v0.3 — ZERO JSON, ZERO serde, ZERO protobuf!
//!
//! Hardened against remote parser/DoS exploits:
//! - Strict `SphincsParams::is_allowed()` whitelist on decode (eliminates remote panic DoS!)
//! - Strict max-length caps on all vectors/strings
//! - Two clean wire planes:
//!     * `PublicWireMessage`: self-authenticating Minicrypt plane (0 OTP bytes consumed)
//!     * `DarkWireMessage`: fixed 224-byte padded plaintext for fixed 256-byte dark OTP buckets!

use lc_lattice::cell::{CausalCell, CausalPayload, NoteCommitment, QuorumCert, SectorAttestation};
use lc_minicrypt::field::{Fp, Fp2};
use lc_minicrypt::keccak::{Hash256, Hash512};
use lc_minicrypt::merkle::MerkleProof;
use lc_minicrypt::sphincs::{
    ForsTreeSig, SphincsParams, SphincsPublicKey, SphincsSignature, XmssLayerSig,
};
use lc_minicrypt::stark::{
    FriLayerOpening, NUM_COLS, StarkProof, StarkPublicInputs, StarkQueryOpening,
};
use lc_minicrypt::wots::{WotsAddress, WotsPublicKey, WotsSignature};
use lc_quantum::otp::OtpFrame;
use lc_spacetime::qvault::QuantumRedemptionReceipt;
use lc_spacetime::relativistic::{RelativisticCommitTranscript, SpacetimeCoord};

const MAX_ITEMS: usize = 4096;
const MAX_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard public wire limit
/// Fixed plaintext bucket size for Dark OTP packets (224B payload + 32B seq/offset/tag = 256B wire bucket!).
pub const DARK_BUCKET_PLAIN_LEN: usize = 224;
/// Fixed total wire size of every Dark OTP packet (0 plaintext header, 0 size fingerprint!).
pub const DARK_BUCKET_WIRE_LEN: usize = 8 + 8 + 16 + DARK_BUCKET_PLAIN_LEN; // 256 bytes

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecError {
    UnexpectedEof,
    LengthLimitExceeded,
    InvalidTag(u8),
    InvalidUtf8,
    TrailingBytes,
    DisallowedSphincsParams,
    DarkPayloadTooLarge,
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

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_f64(&mut self, v: f64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_fp2(&mut self, v: Fp2) {
        self.write_u64(v.c0.as_u64());
        self.write_u64(v.c1.as_u64());
    }

    pub fn write_fixed<const N: usize>(&mut self, arr: &[u8; N]) {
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

    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn read_u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn read_f64(&mut self) -> Result<f64, CodecError> {
        Ok(f64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn read_fp2(&mut self) -> Result<Fp2, CodecError> {
        let c0 = Fp::new(self.read_u64()?);
        let c1 = Fp::new(self.read_u64()?);
        Ok(Fp2::new(c0, c1))
    }

    pub fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        Ok(self.take(N)?.try_into().unwrap())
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

pub fn encode_coord(w: &mut BinWriter, c: &SpacetimeCoord) {
    w.write_u16(c.sector_id);
    w.write_f64(c.x_m);
    w.write_f64(c.y_m);
    w.write_f64(c.z_m);
    w.write_f64(c.t_ns);
}

pub fn decode_coord(r: &mut BinReader<'_>) -> Result<SpacetimeCoord, CodecError> {
    Ok(SpacetimeCoord {
        sector_id: r.read_u16()?,
        x_m: r.read_f64()?,
        y_m: r.read_f64()?,
        z_m: r.read_f64()?,
        t_ns: r.read_f64()?,
    })
}

fn encode_merkle_proof(w: &mut BinWriter, p: &MerkleProof) {
    w.write_u32(p.index as u32);
    w.write_u32(p.siblings.len() as u32);
    for s in &p.siblings {
        w.write_fixed(&s.0);
    }
}

fn decode_merkle_proof(r: &mut BinReader<'_>) -> Result<MerkleProof, CodecError> {
    let index = r.read_u32()? as usize;
    let n = r.read_count()?;
    if n > 64 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut siblings = Vec::with_capacity(n);
    for _ in 0..n {
        siblings.push(Hash256(r.read_fixed::<32>()?));
    }
    Ok(MerkleProof { index, siblings })
}

pub fn encode_wots_pk(w: &mut BinWriter, pk: &WotsPublicKey) {
    w.write_fixed(&pk.pk_seed);
    w.write_u32(pk.addr.layer);
    w.write_u64(pk.addr.tree);
    w.write_u32(pk.addr.keypair);
    w.write_fixed(&pk.root.0);
}

pub fn decode_wots_pk(r: &mut BinReader<'_>) -> Result<WotsPublicKey, CodecError> {
    let pk_seed = r.read_fixed::<32>()?;
    let addr = WotsAddress {
        layer: r.read_u32()?,
        tree: r.read_u64()?,
        keypair: r.read_u32()?,
    };
    let root = Hash256(r.read_fixed::<32>()?);
    Ok(WotsPublicKey { pk_seed, addr, root })
}

fn encode_wots_sig(w: &mut BinWriter, sig: &WotsSignature) {
    w.write_u32(sig.chains.len() as u32);
    for c in &sig.chains {
        w.write_fixed(c);
    }
}

fn decode_wots_sig(r: &mut BinReader<'_>) -> Result<WotsSignature, CodecError> {
    let n = r.read_count()?;
    if n > 256 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut chains = Vec::with_capacity(n);
    for _ in 0..n {
        chains.push(r.read_fixed::<32>()?);
    }
    Ok(WotsSignature { chains })
}

pub fn encode_sphincs_pk(w: &mut BinWriter, pk: &SphincsPublicKey) {
    w.write_u32(pk.params.d as u32);
    w.write_u32(pk.params.subtree_height as u32);
    w.write_u32(pk.params.fors_k as u32);
    w.write_u32(pk.params.fors_a as u32);
    w.write_fixed(&pk.pk_seed);
    w.write_fixed(&pk.root.0);
}

/// Strictly enforces canonical `SphincsParams::is_allowed()` allowlist on wire decode!
pub fn decode_sphincs_pk(r: &mut BinReader<'_>) -> Result<SphincsPublicKey, CodecError> {
    let params = SphincsParams {
        d: r.read_u32()? as usize,
        subtree_height: r.read_u32()? as usize,
        fors_k: r.read_u32()? as usize,
        fors_a: r.read_u32()? as usize,
    };
    if !params.is_allowed() {
        return Err(CodecError::DisallowedSphincsParams);
    }
    let pk_seed = r.read_fixed::<32>()?;
    let root = Hash256(r.read_fixed::<32>()?);
    Ok(SphincsPublicKey {
        params,
        pk_seed,
        root,
    })
}

fn encode_sphincs_sig(w: &mut BinWriter, sig: &SphincsSignature) {
    w.write_fixed(&sig.randomizer);
    w.write_u32(sig.fors_sigs.len() as u32);
    for f in &sig.fors_sigs {
        w.write_fixed(&f.secret_leaf);
        encode_merkle_proof(w, &f.auth_path);
    }
    w.write_u32(sig.ht_sigs.len() as u32);
    for h in &sig.ht_sigs {
        encode_wots_sig(w, &h.wots_sig);
        encode_merkle_proof(w, &h.auth_path);
    }
}

fn decode_sphincs_sig(r: &mut BinReader<'_>) -> Result<SphincsSignature, CodecError> {
    let randomizer = r.read_fixed::<32>()?;
    let fk = r.read_count()?;
    if fk > 64 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut fors_sigs = Vec::with_capacity(fk);
    for _ in 0..fk {
        let secret_leaf = r.read_fixed::<32>()?;
        let auth_path = decode_merkle_proof(r)?;
        fors_sigs.push(ForsTreeSig {
            secret_leaf,
            auth_path,
        });
    }
    let d = r.read_count()?;
    if d > 16 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut ht_sigs = Vec::with_capacity(d);
    for _ in 0..d {
        let wots_sig = decode_wots_sig(r)?;
        let auth_path = decode_merkle_proof(r)?;
        ht_sigs.push(XmssLayerSig {
            wots_sig,
            auth_path,
        });
    }
    Ok(SphincsSignature {
        randomizer,
        fors_sigs,
        ht_sigs,
    })
}

fn encode_stark_proof(w: &mut BinWriter, p: &StarkProof) {
    w.write_u64(p.public_inputs.total_supply.as_u64());
    w.write_u64(p.public_inputs.init_acc.as_u64());
    w.write_u64(p.public_inputs.final_acc.as_u64());
    w.write_fixed(&p.trace_root.0);
    w.write_fixed(&p.comp_root.0);
    for &v in &p.ood_trace_curr {
        w.write_fp2(v);
    }
    for &v in &p.ood_trace_next {
        w.write_fp2(v);
    }
    w.write_fp2(p.ood_comp);
    w.write_u32(p.fri_roots.len() as u32);
    for r in &p.fri_roots {
        w.write_fixed(&r.0);
    }
    w.write_fp2(p.fri_final_constant);
    w.write_u32(p.queries.len() as u32);
    for q in &p.queries {
        w.write_u32(q.index as u32);
        for v in &q.trace_row {
            w.write_u64(v.as_u64());
        }
        encode_merkle_proof(w, &q.trace_proof);
        w.write_fp2(q.comp_val);
        encode_merkle_proof(w, &q.comp_proof);
        w.write_u32(q.fri_layers.len() as u32);
        for fl in &q.fri_layers {
            w.write_fp2(fl.val_pos);
            encode_merkle_proof(w, &fl.proof_pos);
            w.write_fp2(fl.val_neg);
            encode_merkle_proof(w, &fl.proof_neg);
        }
    }
}

fn decode_stark_proof(r: &mut BinReader<'_>) -> Result<StarkProof, CodecError> {
    let public_inputs = StarkPublicInputs {
        total_supply: Fp::new(r.read_u64()?),
        init_acc: Fp::new(r.read_u64()?),
        final_acc: Fp::new(r.read_u64()?),
    };
    let trace_root = Hash256(r.read_fixed::<32>()?);
    let comp_root = Hash256(r.read_fixed::<32>()?);
    let mut ood_trace_curr = [Fp2::ZERO; NUM_COLS];
    for v in &mut ood_trace_curr {
        *v = r.read_fp2()?;
    }
    let mut ood_trace_next = [Fp2::ZERO; NUM_COLS];
    for v in &mut ood_trace_next {
        *v = r.read_fp2()?;
    }
    let ood_comp = r.read_fp2()?;
    let fr_n = r.read_count()?;
    if fr_n > 32 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut fri_roots = Vec::with_capacity(fr_n);
    for _ in 0..fr_n {
        fri_roots.push(Hash256(r.read_fixed::<32>()?));
    }
    let fri_final_constant = r.read_fp2()?;
    let q_n = r.read_count()?;
    if q_n > 64 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut queries = Vec::with_capacity(q_n);
    for _ in 0..q_n {
        let index = r.read_u32()? as usize;
        let mut trace_row = [Fp::ZERO; NUM_COLS];
        for v in &mut trace_row {
            *v = Fp::new(r.read_u64()?);
        }
        let trace_proof = decode_merkle_proof(r)?;
        let comp_val = r.read_fp2()?;
        let comp_proof = decode_merkle_proof(r)?;
        let fl_n = r.read_count()?;
        if fl_n > 32 {
            return Err(CodecError::LengthLimitExceeded);
        }
        let mut fri_layers = Vec::with_capacity(fl_n);
        for _ in 0..fl_n {
            let val_pos = r.read_fp2()?;
            let proof_pos = decode_merkle_proof(r)?;
            let val_neg = r.read_fp2()?;
            let proof_neg = decode_merkle_proof(r)?;
            fri_layers.push(FriLayerOpening {
                val_pos,
                proof_pos,
                val_neg,
                proof_neg,
            });
        }
        queries.push(StarkQueryOpening {
            index,
            trace_row,
            trace_proof,
            comp_val,
            comp_proof,
            fri_layers,
        });
    }
    Ok(StarkProof {
        public_inputs,
        trace_root,
        comp_root,
        ood_trace_curr,
        ood_trace_next,
        ood_comp,
        fri_roots,
        fri_final_constant,
        queries,
    })
}

fn encode_payload(w: &mut BinWriter, p: &CausalPayload) {
    match p {
        CausalPayload::ContinuumGenesis {
            label,
            sphincs_pk,
            sphincs_sig,
        } => {
            w.write_u8(1);
            w.write_str(label);
            encode_sphincs_pk(w, sphincs_pk);
            encode_sphincs_sig(w, sphincs_sig);
        }
        CausalPayload::StarkPrivateTransition { memo, proof } => {
            w.write_u8(2);
            w.write_str(memo);
            encode_stark_proof(w, proof);
        }
        CausalPayload::RelativisticIntent { memo, transcript } => {
            w.write_u8(3);
            w.write_str(memo);
            encode_coord(w, &transcript.commit_coord);
            encode_coord(w, &transcript.reveal_coord);
            w.write_u64(transcript.challenge_x.as_u64());
            w.write_u64(transcript.response_y.as_u64());
            w.write_u64(transcript.revealed_value.as_u64());
            w.write_u64(transcript.revealed_blinding_k.as_u64());
        }
        CausalPayload::QuantumMoneyTransfer { memo, receipt } => {
            w.write_u8(4);
            w.write_str(memo);
            w.write_fixed(&receipt.burned_serial.0);
            w.write_fixed(&receipt.fresh_serial.0);
            w.write_u64(receipt.denomination);
            w.write_u64(receipt.otp_bytes_burned as u64);
            w.write_u64(receipt.mpc_frames_exchanged as u64);
        }
        CausalPayload::CausalSeal {
            content_hash,
            context_tag,
        } => {
            w.write_u8(5);
            w.write_fixed(&content_hash.0);
            w.write_fixed(&context_tag.0);
        }
        CausalPayload::ColdRootRecovery { sphincs_sig } => {
            w.write_u8(6);
            encode_sphincs_sig(w, sphincs_sig);
        }
        CausalPayload::NoteMint { output } => {
            w.write_u8(7);
            w.write_fixed(&output.commitment.0);
            w.write_u64(output.public_value);
        }
        CausalPayload::NoteTransfer {
            input_commitment,
            input_value,
            input_salt,
            nullifier,
            outputs,
        } => {
            w.write_u8(8);
            w.write_fixed(&input_commitment.0);
            w.write_u64(*input_value);
            w.write_fixed(input_salt);
            w.write_fixed(&nullifier.0);
            w.write_u32(outputs.len() as u32);
            for o in outputs {
                w.write_fixed(&o.commitment.0);
                w.write_u64(o.public_value);
            }
        }
    }
}

fn decode_payload(r: &mut BinReader<'_>) -> Result<CausalPayload, CodecError> {
    match r.read_u8()? {
        1 => Ok(CausalPayload::ContinuumGenesis {
            label: r.read_str()?,
            sphincs_pk: decode_sphincs_pk(r)?,
            sphincs_sig: decode_sphincs_sig(r)?,
        }),
        2 => Ok(CausalPayload::StarkPrivateTransition {
            memo: r.read_str()?,
            proof: decode_stark_proof(r)?,
        }),
        3 => Ok(CausalPayload::RelativisticIntent {
            memo: r.read_str()?,
            transcript: RelativisticCommitTranscript {
                commit_coord: decode_coord(r)?,
                reveal_coord: decode_coord(r)?,
                challenge_x: Fp::new(r.read_u64()?),
                response_y: Fp::new(r.read_u64()?),
                revealed_value: Fp::new(r.read_u64()?),
                revealed_blinding_k: Fp::new(r.read_u64()?),
            },
        }),
        4 => Ok(CausalPayload::QuantumMoneyTransfer {
            memo: r.read_str()?,
            receipt: QuantumRedemptionReceipt {
                burned_serial: Hash512(r.read_fixed::<64>()?),
                fresh_serial: Hash512(r.read_fixed::<64>()?),
                denomination: r.read_u64()?,
                otp_bytes_burned: r.read_u64()? as usize,
                mpc_frames_exchanged: r.read_u64()? as usize,
            },
        }),
        5 => Ok(CausalPayload::CausalSeal {
            content_hash: Hash512(r.read_fixed::<64>()?),
            context_tag: Hash256(r.read_fixed::<32>()?),
        }),
        6 => Ok(CausalPayload::ColdRootRecovery {
            sphincs_sig: decode_sphincs_sig(r)?,
        }),
        7 => Ok(CausalPayload::NoteMint {
            output: NoteCommitment {
                commitment: Hash512(r.read_fixed::<64>()?),
                public_value: r.read_u64()?,
            },
        }),
        8 => {
            let input_commitment = Hash512(r.read_fixed::<64>()?);
            let input_value = r.read_u64()?;
            let input_salt = r.read_fixed::<32>()?;
            let nullifier = Hash512(r.read_fixed::<64>()?);
            let n = r.read_count()?;
            if n > 16 {
                return Err(CodecError::LengthLimitExceeded);
            }
            let mut outputs = Vec::with_capacity(n);
            for _ in 0..n {
                outputs.push(NoteCommitment {
                    commitment: Hash512(r.read_fixed::<64>()?),
                    public_value: r.read_u64()?,
                });
            }
            Ok(CausalPayload::NoteTransfer {
                input_commitment,
                input_value,
                input_salt,
                nullifier,
                outputs,
            })
        }
        t => Err(CodecError::InvalidTag(t)),
    }
}

pub fn encode_cell(cell: &CausalCell) -> Vec<u8> {
    let mut w = BinWriter::new();
    encode_cell_into(&mut w, cell);
    w.into_bytes()
}

pub fn encode_cell_into(w: &mut BinWriter, cell: &CausalCell) {
    w.write_fixed(&cell.cell_id.0);
    w.write_u32(cell.past_cone.len() as u32);
    for p in &cell.past_cone {
        w.write_fixed(&p.0);
    }
    encode_coord(w, &cell.origin);
    w.write_fixed(&cell.continuum_id.0);
    w.write_u64(cell.epoch);
    encode_wots_pk(w, &cell.wots_pk);
    encode_wots_pk(w, &cell.next_wots_pk);
    encode_payload(w, &cell.payload);
    encode_wots_sig(w, &cell.ratchet_sig);
    w.write_u64(cell.spam_nonce);
}

pub fn decode_cell(bytes: &[u8]) -> Result<CausalCell, CodecError> {
    let mut r = BinReader::new(bytes);
    let c = decode_cell_from(&mut r)?;
    r.finish()?;
    Ok(c)
}

pub fn decode_cell_from(r: &mut BinReader<'_>) -> Result<CausalCell, CodecError> {
    let cell_id = Hash512(r.read_fixed::<64>()?);
    let pn = r.read_count()?;
    if pn > 64 {
        return Err(CodecError::LengthLimitExceeded);
    }
    let mut past_cone = Vec::with_capacity(pn);
    for _ in 0..pn {
        past_cone.push(Hash512(r.read_fixed::<64>()?));
    }
    let origin = decode_coord(r)?;
    let continuum_id = Hash512(r.read_fixed::<64>()?);
    let epoch = r.read_u64()?;
    let wots_pk = decode_wots_pk(r)?;
    let next_wots_pk = decode_wots_pk(r)?;
    let payload = decode_payload(r)?;
    let ratchet_sig = decode_wots_sig(r)?;
    let spam_nonce = r.read_u64()?;
    Ok(CausalCell {
        cell_id,
        past_cone,
        origin,
        continuum_id,
        epoch,
        wots_pk,
        next_wots_pk,
        payload,
        ratchet_sig,
        spam_nonce,
    })
}

pub fn encode_attestation_into(w: &mut BinWriter, att: &SectorAttestation) {
    w.write_u16(att.sector_id);
    w.write_fixed(&att.cell_id.0);
    encode_coord(w, &att.attested_at);
    encode_sphincs_sig(w, &att.sphincs_sig);
}

pub fn decode_attestation_from(r: &mut BinReader<'_>) -> Result<SectorAttestation, CodecError> {
    Ok(SectorAttestation {
        sector_id: r.read_u16()?,
        cell_id: Hash512(r.read_fixed::<64>()?),
        attested_at: decode_coord(r)?,
        sphincs_sig: decode_sphincs_sig(r)?,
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

/// Plane 1 — Self-Authenticating Public Minicrypt Messages (ZERO OTP bytes consumed!).
#[derive(Clone, Debug)]
pub enum PublicWireMessage {
    StatusReq,
    StatusResp {
        sector_id: u16,
        sector_name: String,
        coord: SpacetimeCoord,
        cell_count: u64,
        finalized_count: u64,
        frontier: Vec<Hash512>,
        sector_pk: SphincsPublicKey,
    },
    SubmitCell(CausalCell),
    SubmitAck {
        accepted: bool,
        reason: String,
        attestation: Option<SectorAttestation>,
    },
    /// Peer-to-peer gossip of a staged cell across the validator mesh!
    GossipCell(CausalCell),
    /// Peer-to-peer gossip of a signed SPHINCS+ sector attestation!
    GossipAttestation(SectorAttestation),
    /// Paginated Quorum-Certified catch-up sync request!
    SyncReq {
        known_count: u64,
    },
    /// Paginated Quorum-Certified catch-up sync response (`(CausalCell, QuorumCert)` pairs)!
    SyncResp {
        entries: Vec<(CausalCell, QuorumCert)>,
    },
}

pub fn encode_public_msg(msg: &PublicWireMessage) -> Vec<u8> {
    let mut w = BinWriter::new();
    match msg {
        PublicWireMessage::StatusReq => w.write_u8(1),
        PublicWireMessage::StatusResp {
            sector_id,
            sector_name,
            coord,
            cell_count,
            finalized_count,
            frontier,
            sector_pk,
        } => {
            w.write_u8(2);
            w.write_u16(*sector_id);
            w.write_str(sector_name);
            encode_coord(&mut w, coord);
            w.write_u64(*cell_count);
            w.write_u64(*finalized_count);
            w.write_u32(frontier.len() as u32);
            for f in frontier {
                w.write_fixed(&f.0);
            }
            encode_sphincs_pk(&mut w, sector_pk);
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
            w.write_u8(if *accepted { 1 } else { 0 });
            w.write_str(reason);
            match attestation {
                Some(a) => {
                    w.write_u8(1);
                    encode_attestation_into(&mut w, a);
                }
                None => w.write_u8(0),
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
    }
    w.into_bytes()
}

pub fn decode_public_msg(bytes: &[u8]) -> Result<PublicWireMessage, CodecError> {
    let mut r = BinReader::new(bytes);
    let msg = match r.read_u8()? {
        1 => PublicWireMessage::StatusReq,
        2 => {
            let sector_id = r.read_u16()?;
            let sector_name = r.read_str()?;
            let coord = decode_coord(&mut r)?;
            let cell_count = r.read_u64()?;
            let finalized_count = r.read_u64()?;
            let fn_cnt = r.read_count()?;
            let mut frontier = Vec::with_capacity(fn_cnt);
            for _ in 0..fn_cnt {
                frontier.push(Hash512(r.read_fixed::<64>()?));
            }
            let sector_pk = decode_sphincs_pk(&mut r)?;
            PublicWireMessage::StatusResp {
                sector_id,
                sector_name,
                coord,
                cell_count,
                finalized_count,
                frontier,
                sector_pk,
            }
        }
        3 => PublicWireMessage::SubmitCell(decode_cell_from(&mut r)?),
        4 => {
            let accepted = r.read_u8()? != 0;
            let reason = r.read_str()?;
            let attestation = if r.read_u8()? != 0 {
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
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                let c = decode_cell_from(&mut r)?;
                let qc = decode_quorum_cert_from(&mut r)?;
                entries.push((c, qc));
            }
            PublicWireMessage::SyncResp { entries }
        }
        7 => PublicWireMessage::GossipCell(decode_cell_from(&mut r)?),
        8 => PublicWireMessage::GossipAttestation(decode_attestation_from(&mut r)?),
        t => return Err(CodecError::InvalidTag(t)),
    };
    r.finish()?;
    Ok(msg)
}

/// Plane 2 — Dark Fixed-Bucket OTP + Carter-Wegman Messages (IT-MPC Shares & Dead-Drops ONLY!).
/// Always padded to EXACTLY 224 bytes plaintext -> 256 bytes fixed wire bucket (ZERO DPI size/magic leak!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DarkWireMessage {
    /// Stores strictly THIS node's own single Shamir share (`party_id == sector_id + 1`).
    MpcShareStore {
        session_id: u64,
        party_id: u16,
        share_val: Fp,
    },
    /// Retrieves strictly THIS node's own single Shamir share (never reconstructs on server!).
    MpcSharePull { session_id: u64 },
    /// Reply carrying strictly this node's own single share (or None if missing).
    MpcShareReply {
        session_id: u64,
        party_id: u16,
        share_val: Option<Fp>,
    },
    /// Encrypted dead-drop message stored in volatile node inbox (max 200 bytes per bucket).
    DarkDeadDrop { drop_id: u64, payload: Vec<u8> },
    /// Generic dark acknowledgement.
    DarkAck { ok: bool, code: u16 },
}

/// Encodes a `DarkWireMessage` into an exact fixed 224-byte padded plaintext bucket.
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
            w.write_u64(share_val.as_u64());
        }
        DarkWireMessage::MpcSharePull { session_id } => {
            w.write_u8(2);
            w.write_u64(*session_id);
        }
        DarkWireMessage::MpcShareReply {
            session_id,
            party_id,
            share_val,
        } => {
            w.write_u8(3);
            w.write_u64(*session_id);
            w.write_u16(*party_id);
            match share_val {
                Some(v) => {
                    w.write_u8(1);
                    w.write_u64(v.as_u64());
                }
                None => w.write_u8(0),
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
        DarkWireMessage::DarkAck { ok, code } => {
            w.write_u8(5);
            w.write_u8(if *ok { 1 } else { 0 });
            w.write_u16(*code);
        }
    }
    let body = w.into_bytes();
    if body.len() > DARK_BUCKET_PLAIN_LEN - 2 {
        return Err(CodecError::DarkPayloadTooLarge);
    }
    let mut bucket = [0u8; DARK_BUCKET_PLAIN_LEN];
    bucket[0..2].copy_from_slice(&(body.len() as u16).to_le_bytes());
    bucket[2..2 + body.len()].copy_from_slice(&body);
    // Remaining bytes are zero-padded prior to Shannon-perfect OTP XOR -> indistinguishable white noise!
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
    let mut r = BinReader::new(&bucket[2..2 + len]);
    let msg = match r.read_u8()? {
        1 => DarkWireMessage::MpcShareStore {
            session_id: r.read_u64()?,
            party_id: r.read_u16()?,
            share_val: Fp::new(r.read_u64()?),
        },
        2 => DarkWireMessage::MpcSharePull {
            session_id: r.read_u64()?,
        },
        3 => {
            let session_id = r.read_u64()?;
            let party_id = r.read_u16()?;
            let share_val = if r.read_u8()? != 0 {
                Some(Fp::new(r.read_u64()?))
            } else {
                None
            };
            DarkWireMessage::MpcShareReply {
                session_id,
                party_id,
                share_val,
            }
        }
        4 => DarkWireMessage::DarkDeadDrop {
            drop_id: r.read_u64()?,
            payload: r.read_bytes()?,
        },
        5 => DarkWireMessage::DarkAck {
            ok: r.read_u8()? != 0,
            code: r.read_u16()?,
        },
        t => return Err(CodecError::InvalidTag(t)),
    };
    r.finish()?;
    Ok(msg)
}

/// Packs a fixed 224-byte ciphertext `OtpFrame` into a headerless 256-byte dark wire bucket!
pub fn pack_dark_otp_frame(f: &OtpFrame) -> [u8; DARK_BUCKET_WIRE_LEN] {
    assert_eq!(f.ciphertext.len(), DARK_BUCKET_PLAIN_LEN);
    let mut out = [0u8; DARK_BUCKET_WIRE_LEN];
    out[0..8].copy_from_slice(&f.seq.to_le_bytes());
    out[8..16].copy_from_slice(&(f.tape_offset as u64).to_le_bytes());
    out[16..32].copy_from_slice(&f.cw_tag);
    out[32..32 + DARK_BUCKET_PLAIN_LEN].copy_from_slice(&f.ciphertext);
    out
}

pub fn unpack_dark_otp_frame(buf: &[u8; DARK_BUCKET_WIRE_LEN]) -> OtpFrame {
    OtpFrame {
        seq: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
        tape_offset: u64::from_le_bytes(buf[8..16].try_into().unwrap()) as usize,
        cw_tag: buf[16..32].try_into().unwrap(),
        ciphertext: buf[32..32 + DARK_BUCKET_PLAIN_LEN].to_vec(),
    }
}
