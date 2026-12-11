//! Shared Network Manifest (`manifest.vcman`) for v0.5 multi-host quorum & controlled issuance.
//!
//! Uses exact NIST FIPS 205 `SLH-DSA-SHAKE-128f` validator keys (`SlhPublicKey`, 32 bytes).
//! Rules:
//! - `network_id` is ALWAYS derived as domain-separated `SHAKE256("VC-NETWORK-MANIFEST-V5" || canonical_bytes)` (256 bits).
//! - Rejects any manifest violating Byzantine quorum safety: requires strictly **`3 * q > 2 * n`**
//!   (rejects `3/5` and `2/3` where `f = 0`; accepts `4/5`, `3/4`, `2/2`, `1/1`).
//! - `max_supply_cap` strictly INCLUDES all `genesis_allocations`.

use crate::cell::{DEFAULT_ANTISPAM_BITS, DEFAULT_GENESIS_ANTISPAM_BITS, NoteOutput};
use lc_minicrypt::keccak::{Hash256, Hash512};
use lc_minicrypt::slh_dsa::{SLH_PK_BYTES, SlhPublicKey};
use std::collections::{HashMap, HashSet};

pub const MANIFEST_MAGIC: &[u8; 8] = b"VCMAN005";
pub const V05_VALIDATOR_SET_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    EmptyValidators,
    DuplicateSectorId(u16),
    DuplicateValidatorPublicKey(u16),
    InvalidQuorumThreshold { q: usize, n: usize },
    ZeroValueGenesisNote,
    SupplyOverflow,
    GenesisExceedsSupplyCap { genesis_sum: u64, cap: u64 },
    InvalidEncoding(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorEntry {
    pub sector_id: u16,
    pub name: String,
    pub pk: SlhPublicKey,
    pub public_addr: String,
    pub dark_addr: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintAuthority {
    pub continuum_id: Hash512,
    /// Hard total supply ceiling INCLUDING all `genesis_allocations`.
    pub max_supply_cap: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkManifest {
    pub validator_set_version: u32,
    pub quorum_threshold: usize,
    pub min_antispam_bits: u32,
    pub genesis_antispam_bits: u32,
    pub validators: Vec<ValidatorEntry>,
    pub genesis_allocations: Vec<NoteOutput>,
    pub mint_authority: Option<MintAuthority>,
}

impl NetworkManifest {
    pub fn new(
        validators: Vec<ValidatorEntry>,
        quorum_threshold: usize,
        genesis_allocations: Vec<NoteOutput>,
        mint_authority: Option<MintAuthority>,
    ) -> Result<Self, ManifestError> {
        let m = Self {
            validator_set_version: V05_VALIDATOR_SET_VERSION,
            quorum_threshold,
            min_antispam_bits: DEFAULT_ANTISPAM_BITS,
            genesis_antispam_bits: DEFAULT_GENESIS_ANTISPAM_BITS,
            validators,
            genesis_allocations,
            mint_authority,
        };
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        let n = self.validators.len();
        if n == 0 {
            return Err(ManifestError::EmptyValidators);
        }
        let q = self.quorum_threshold;
        if q == 0 || q > n || 3 * q <= 2 * n {
            return Err(ManifestError::InvalidQuorumThreshold { q, n });
        }
        let mut seen = HashSet::with_capacity(n);
        let mut seen_pks = HashSet::with_capacity(n);
        for v in &self.validators {
            if !seen.insert(v.sector_id) {
                return Err(ManifestError::DuplicateSectorId(v.sector_id));
            }
            if !seen_pks.insert(v.pk.to_bytes()) {
                return Err(ManifestError::DuplicateValidatorPublicKey(v.sector_id));
            }
        }
        let mut genesis_sum = 0u64;
        for g in &self.genesis_allocations {
            if g.public_value == 0 {
                return Err(ManifestError::ZeroValueGenesisNote);
            }
            genesis_sum = genesis_sum
                .checked_add(g.public_value)
                .ok_or(ManifestError::SupplyOverflow)?;
        }
        if let Some(auth) = self.mint_authority {
            if genesis_sum > auth.max_supply_cap {
                return Err(ManifestError::GenesisExceedsSupplyCap {
                    genesis_sum,
                    cap: auth.max_supply_cap,
                });
            }
        }
        Ok(())
    }

    pub fn genesis_supply_sum(&self) -> Result<u64, ManifestError> {
        let mut sum = 0u64;
        for g in &self.genesis_allocations {
            sum = sum
                .checked_add(g.public_value)
                .ok_or(ManifestError::SupplyOverflow)?;
        }
        Ok(sum)
    }

    pub fn sector_keys_map(&self) -> HashMap<u16, SlhPublicKey> {
        self.validators
            .iter()
            .map(|v| (v.sector_id, v.pk))
            .collect()
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&self.validator_set_version.to_le_bytes());
        out.extend_from_slice(&(self.quorum_threshold as u32).to_le_bytes());
        out.extend_from_slice(&self.min_antispam_bits.to_le_bytes());
        out.extend_from_slice(&self.genesis_antispam_bits.to_le_bytes());

        let mut sorted_vals = self.validators.clone();
        sorted_vals.sort_by_key(|v| v.sector_id);
        out.extend_from_slice(&(sorted_vals.len() as u32).to_le_bytes());
        for v in &sorted_vals {
            out.extend_from_slice(&v.sector_id.to_le_bytes());
            write_str(&mut out, &v.name);
            out.extend_from_slice(&v.pk.to_bytes());
            write_str(&mut out, &v.public_addr);
            write_str(&mut out, &v.dark_addr);
        }

        out.extend_from_slice(&(self.genesis_allocations.len() as u32).to_le_bytes());
        for g in &self.genesis_allocations {
            out.extend_from_slice(&g.commitment.0);
            out.extend_from_slice(&g.public_value.to_le_bytes());
        }

        match self.mint_authority {
            None => out.push(0),
            Some(ma) => {
                out.push(1);
                out.extend_from_slice(&ma.continuum_id.0);
                out.extend_from_slice(&ma.max_supply_cap.to_le_bytes());
            }
        }
        out
    }

    pub fn network_id(&self) -> Hash256 {
        Hash256::domain(b"VC-NETWORK-MANIFEST-V5", &[&self.canonical_bytes()])
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ManifestError> {
        let mut pos = 0usize;
        let magic = take(bytes, &mut pos, 8)?;
        if magic != MANIFEST_MAGIC {
            return Err(ManifestError::InvalidEncoding("bad manifest magic"));
        }
        let validator_set_version = read_u32(bytes, &mut pos)?;
        let quorum_threshold = read_u32(bytes, &mut pos)? as usize;
        let min_antispam_bits = read_u32(bytes, &mut pos)?;
        let genesis_antispam_bits = read_u32(bytes, &mut pos)?;

        let v_cnt = read_u32(bytes, &mut pos)? as usize;
        if v_cnt > 1024 {
            return Err(ManifestError::InvalidEncoding("too many validators"));
        }
        let mut validators = Vec::with_capacity(v_cnt);
        let mut prev_sector_id: Option<u16> = None;
        for _ in 0..v_cnt {
            let sector_id = read_u16(bytes, &mut pos)?;
            if let Some(prev) = prev_sector_id {
                if sector_id <= prev {
                    return Err(ManifestError::InvalidEncoding(
                        "validators must be strictly sorted by sector_id",
                    ));
                }
            }
            prev_sector_id = Some(sector_id);
            let name = read_str(bytes, &mut pos)?;
            let pk_bytes: [u8; SLH_PK_BYTES] = take(bytes, &mut pos, SLH_PK_BYTES)?
                .try_into()
                .unwrap();
            let pk = SlhPublicKey::from_bytes(&pk_bytes);
            let public_addr = read_str(bytes, &mut pos)?;
            let dark_addr = read_str(bytes, &mut pos)?;
            validators.push(ValidatorEntry {
                sector_id,
                name,
                pk,
                public_addr,
                dark_addr,
            });
        }

        let g_cnt = read_u32(bytes, &mut pos)? as usize;
        if g_cnt > 65_536 {
            return Err(ManifestError::InvalidEncoding("too many genesis allocations"));
        }
        let mut genesis_allocations = Vec::with_capacity(g_cnt);
        for _ in 0..g_cnt {
            let comm: [u8; 64] = take(bytes, &mut pos, 64)?.try_into().unwrap();
            let public_value = read_u64(bytes, &mut pos)?;
            genesis_allocations.push(NoteOutput {
                commitment: Hash512(comm),
                public_value,
            });
        }

        let ma_tag = take(bytes, &mut pos, 1)?[0];
        let mint_authority = match ma_tag {
            0 => None,
            1 => {
                let cid: [u8; 64] = take(bytes, &mut pos, 64)?.try_into().unwrap();
                let max_supply_cap = read_u64(bytes, &mut pos)?;
                Some(MintAuthority {
                    continuum_id: Hash512(cid),
                    max_supply_cap,
                })
            }
            _ => {
                return Err(ManifestError::InvalidEncoding(
                    "non-canonical mint_authority bool",
                ));
            }
        };

        if pos != bytes.len() {
            return Err(ManifestError::InvalidEncoding("trailing bytes in manifest"));
        }

        let m = Self {
            validator_set_version,
            quorum_threshold,
            min_antispam_bits,
            genesis_antispam_bits,
            validators,
            genesis_allocations,
            mint_authority,
        };
        m.validate()?;
        Ok(m)
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], ManifestError> {
    if pos.checked_add(n).is_none_or(|end| end > buf.len()) {
        return Err(ManifestError::InvalidEncoding("unexpected EOF"));
    }
    let slice = &buf[*pos..*pos + n];
    *pos += n;
    Ok(slice)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, ManifestError> {
    Ok(u16::from_le_bytes(take(buf, pos, 2)?.try_into().unwrap()))
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, ManifestError> {
    Ok(u32::from_le_bytes(take(buf, pos, 4)?.try_into().unwrap()))
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Result<u64, ManifestError> {
    Ok(u64::from_le_bytes(take(buf, pos, 8)?.try_into().unwrap()))
}

fn read_str(buf: &[u8], pos: &mut usize) -> Result<String, ManifestError> {
    let len = read_u32(buf, pos)? as usize;
    if len > 4096 {
        return Err(ManifestError::InvalidEncoding("string too long"));
    }
    let bytes = take(buf, pos, len)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| ManifestError::InvalidEncoding("invalid UTF-8"))
}
