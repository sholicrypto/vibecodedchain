//! On-Disk Store v0.5.1 — Hardened Hot Capsules, Persistent Validator Signer Counter,
//! Exclusive-Locked Headerless OTP Pads (`flock` + `pair_id`), Checksummed Torn-Tail-Safe
//! `LatticeLog` / `ConsensusWal`, Pending Dark Frames, and Wallet Note Persistence.
//!
//! Honest storage notes:
//! - Secret files are created with `0o600` directly at `open()` time on Unix (no `0o644` TOCTOU).
//! - `write_file_atomic` fsyncs the temp file, renames, AND fsyncs the parent directory.
//! - On APFS/NVMe Copy-on-Write filesystems, `write_all(0)` does not erase underlying NAND flash
//!   blocks; mount hot pads on volatile `tmpfs` / RAM-disk for physical erasure.

use crate::codec::{
    BinReader, BinWriter, DARK_BUCKET_PLAIN_LEN, DARK_BUCKET_WIRE_LEN, decode_attestation_from,
    decode_cell, decode_cell_from, decode_finalized_entry, decode_slh_pk, decode_xmss_root,
    encode_attestation_into, encode_cell, encode_cell_into, encode_finalized_entry, encode_slh_pk,
    encode_xmss_root,
};
use lc_lattice::cell::{CausalCell, MAX_BATCH_CELLS, QuorumCert, SectorAttestation};
use lc_lattice::continuum::{HashRatchetContinuum, PreparedRolloverTree};
use lc_minicrypt::entropy::{ShakeRng, fill_raw_os_entropy, zeroize_bytes};
use lc_minicrypt::field::{Fp, GOLDILOCKS_MODULUS};
use lc_minicrypt::keccak::{Hash512, sha3_256};
use lc_minicrypt::slh_dsa::{
    N, SLH_SK_BYTES, SlhPublicKey, SlhSecretKey, SlhSignature, xmss_account_build_cache,
};
use lc_quantum::otp::OtpError;
use lc_quantum::poly1305::{ct_eq_16, poly1305_clamped_r_is_zero, poly1305_mac};
use lc_spacetime::mpc::Share;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const PAD_MAGIC: &[u8; 8] = b"VCPAD006";
/// Header layout (56 bytes):
///   `[0..8]`   magic (`VCPAD006`)
///   `[8]`      direction (`DIR_TX = 0xA1` | `DIR_RX = 0xB2`)
///   `[9..16]`  reserved zeros
///   `[16..24]` `seq: u64` (LE)
///   `[24..32]` `cursor: u64` (LE)
///   `[32..40]` `total_bytes: u64` (LE)
///   `[40..56]` `pair_id: [u8; 16]` (unique per forged pair; TX & RX of one node MUST differ!)
const PAD_HEADER_LEN: u64 = 56;
pub const DIR_TX: u8 = 0xA1;
pub const DIR_RX: u8 = 0xB2;

/// Each Dark Plane slot consumes 32B Poly1305 key + 240B XOR pad = 272 bytes.
pub const DARK_SLOT_KEY_BYTES: usize = 32;
pub const DARK_SLOT_STRIDE: usize = DARK_SLOT_KEY_BYTES + DARK_BUCKET_PLAIN_LEN; // 272 bytes
/// Forward resynchronization window on dropped frames (`N4`).
pub const MAX_SKIP_WINDOW: usize = 32;

const HOT_CAPSULE_MAGIC: &[u8; 8] = b"VCHOT007";
const XMSS_CACHE_MAGIC: &[u8; 8] = b"VXCAC005";
const LOG_MAGIC: &[u8; 8] = b"VCLOG007";
const WAL_MAGIC: &[u8; 8] = b"VCWAL007";
const VALIDATOR_CNT_MAGIC: &[u8; 8] = b"VCCNT005";
const MPC_DB_MAGIC: &[u8; 8] = b"VCMPC005";
const PENDING_DARK_MAGIC: &[u8; 8] = b"VCDPK007";
const DARK_RX_CACHE_MAGIC: &[u8; 8] = b"VCDRX006";
const WALLET_NOTES_MAGIC: &[u8; 8] = b"VCNOT006";
const PENDING_TREE_MAGIC: &[u8; 8] = b"VCTRE008";

/// Diagnostic signature counter cap (SLH-DSA-SHAKE-128f supports up to 2^64 signatures).
pub const DEFAULT_VALIDATOR_MAX_SIGNATURES: u64 = 1u64 << 40;

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[cfg(unix)]
const LOCK_EX: i32 = 2;
#[cfg(unix)]
const LOCK_NB: i32 = 4;

#[cfg(unix)]
fn acquire_exclusive_flock(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
    if rc != 0 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "exclusive flock failed on .vcpad (already opened by another handle/process): {}",
                io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn acquire_exclusive_flock(_file: &File) -> io::Result<()> {
    Ok(())
}

/// Exclusive directory lock guard (`<dir>/.node.lock`, held until dropped) preventing two node
/// or console processes from concurrently mutating the same WAL, log, capsule, or pad directory!
pub struct DataDirLock {
    _file: File,
}

pub fn acquire_dir_lock(dir: &Path) -> io::Result<DataDirLock> {
    fs::create_dir_all(dir)?;
    let lock_path = dir.join(".node.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    acquire_exclusive_flock(&file).map_err(|_| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "data directory `{}` is already exclusively locked by another running instance",
                dir.display()
            ),
        )
    })?;
    Ok(DataDirLock { _file: file })
}

#[cfg(unix)]
fn create_file_with_perms(path: &Path, owner_only: bool) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    if owner_only {
        opts.mode(0o600);
    }
    let f = opts.open(path)?;
    if owner_only {
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(f)
}

#[cfg(not(unix))]
fn create_file_with_perms(path: &Path, _owner_only: bool) -> io::Result<File> {
    File::create(path)
}

#[cfg(unix)]
pub fn set_owner_only_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn set_owner_only_perms(_path: &Path) {}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(df) = File::open(dir) {
            df.sync_all()?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Unique temp file name per target path (never collides between `a.vckey` and `a.xmsscache`).
fn atomic_tmp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("file"));
    name.push(".tmp.atomic");
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(name),
        _ => PathBuf::from(name),
    }
}

/// Writes `data` atomically (`open(0o600) -> write -> fsync -> rename -> dir fsync`).
pub fn write_file_atomic(path: &Path, data: &[u8], owner_only: bool) -> io::Result<()> {
    if let Some(p) = path.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p)?;
        }
    }
    let tmp = atomic_tmp_path(path);
    let mut f = create_file_with_perms(&tmp, owner_only)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    sync_parent_dir(path)?;
    Ok(())
}

/// Computes an 8-byte integrity tag for a `LatticeLog` or `ConsensusWal` record body.
fn record_checksum(domain: &[u8], body: &[u8]) -> [u8; 8] {
    let mut buf = Vec::with_capacity(domain.len() + body.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(body);
    let digest = sha3_256(&buf);
    digest[0..8].try_into().unwrap()
}

/// Computes a 4-byte integrity tag protecting the 4-byte record `len` header so a bitflip in `len`
/// fails FATALLY instead of being misclassified as a mid-write torn tail (`M-NEW-3`).
fn record_header_checksum(domain: &[u8], len: u32) -> [u8; 4] {
    let mut buf = Vec::with_capacity(domain.len() + 4);
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&len.to_le_bytes());
    let digest = sha3_256(&buf);
    digest[0..4].try_into().unwrap()
}

// =================================================================================================
// Persistent FIPS 205 Validator Signer with Monotonic Fsync Signature Counter (K2 / B-M5)
// =================================================================================================

#[derive(Debug)]
pub enum SignerError {
    SignatureLimitExceeded { signed: u64, max: u64 },
    Io(io::Error),
}

impl From<io::Error> for SignerError {
    fn from(e: io::Error) -> Self {
        SignerError::Io(e)
    }
}

/// Persistent FIPS 205 `SLH-DSA-SHAKE-128f` validator signer with durable fsync signature counter.
pub struct ValidatorSigner {
    sk: SlhSecretKey,
    counter_path: PathBuf,
    signed_count: u64,
    max_signatures: u64,
}

impl ValidatorSigner {
    /// Generates a brand-new `validator.vcsec` (64B, `0o600`) and `validator.vccnt` in `dir`.
    /// Refuses to overwrite an existing `validator.vcsec`.
    pub fn generate_in_dir(dir: &Path, max_signatures: u64) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let sk_path = dir.join("validator.vcsec");
        if sk_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("refusing to overwrite existing {}", sk_path.display()),
            ));
        }
        let mut rng = ShakeRng::from_os();
        let sk = SlhSecretKey::generate(&mut rng);
        let mut raw = sk.to_bytes();
        write_file_atomic(&sk_path, &raw, true)?;
        zeroize_bytes(&mut raw);

        let counter_path = dir.join("validator.vccnt");
        let signer = Self {
            sk,
            counter_path,
            signed_count: 0,
            max_signatures,
        };
        signer.persist_counter_value(0)?;
        Ok(signer)
    }

    /// Loads an existing `validator.vcsec` and its persistent `validator.vccnt` from `dir`.
    /// Fail-closed: if `validator.vccnt` is missing or corrupt while `validator.vcsec` exists,
    /// returns `Err(InvalidData)` instead of silently resetting `signed_count` to `0`!
    pub fn load_from_dir(dir: &Path) -> io::Result<Self> {
        let sk_path = dir.join("validator.vcsec");
        let mut raw = fs::read(&sk_path)?;
        if raw.len() != SLH_SK_BYTES {
            zeroize_bytes(&mut raw);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt validator.vcsec (expected 64 bytes for FIPS 205 SLH-DSA-SHAKE-128f)",
            ));
        }
        let mut arr: [u8; SLH_SK_BYTES] = raw.as_slice().try_into().unwrap();
        let sk = SlhSecretKey::from_bytes(&arr);
        zeroize_bytes(&mut raw);
        zeroize_bytes(&mut arr);
        set_owner_only_perms(&sk_path);

        let counter_path = dir.join("validator.vccnt");
        if !counter_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing validator.vccnt for existing validator.vcsec (refusing to reset counter)",
            ));
        }
        let c_raw = fs::read(&counter_path)?;
        if c_raw.len() != 24 || &c_raw[0..8] != VALIDATOR_CNT_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt validator.vccnt",
            ));
        }
        let signed_count = u64::from_le_bytes(c_raw[8..16].try_into().unwrap());
        let max_signatures = u64::from_le_bytes(c_raw[16..24].try_into().unwrap());

        Ok(Self {
            sk,
            counter_path,
            signed_count,
            max_signatures,
        })
    }

    /// Loads if present, otherwise generates a new validator key in `dir` (for local sandboxes).
    pub fn load_or_generate(dir: &Path, max_signatures: u64) -> io::Result<Self> {
        if dir.join("validator.vcsec").exists() {
            Self::load_from_dir(dir)
        } else {
            Self::generate_in_dir(dir, max_signatures)
        }
    }

    pub fn public_key(&self) -> SlhPublicKey {
        self.sk.public_key()
    }

    pub fn signed_count(&self) -> u64 {
        self.signed_count
    }

    pub fn max_signatures(&self) -> u64 {
        self.max_signatures
    }

    fn persist_counter_value(&self, next_count: u64) -> io::Result<()> {
        let mut buf = [0u8; 24];
        buf[0..8].copy_from_slice(VALIDATOR_CNT_MAGIC);
        buf[8..16].copy_from_slice(&next_count.to_le_bytes());
        buf[16..24].copy_from_slice(&self.max_signatures.to_le_bytes());
        write_file_atomic(&self.counter_path, &buf, true)
    }

    /// Atomically persists & fsyncs `signed_count + 1` BEFORE mutating memory or producing the signature.
    pub fn sign_pure(
        &mut self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut ShakeRng,
    ) -> Result<SlhSignature, SignerError> {
        if self.signed_count >= self.max_signatures {
            return Err(SignerError::SignatureLimitExceeded {
                signed: self.signed_count,
                max: self.max_signatures,
            });
        }
        let next = self.signed_count + 1;
        self.persist_counter_value(next)?;
        self.signed_count = next;
        let addrnd = rng.random_array::<N>();
        Ok(self.sk.sign_pure(msg, ctx, Some(addrnd)))
    }
}

// =================================================================================================
// Durable Per-Node IT-MPC Share Store (`mpc_shares.vcdb`, 0o600)
// =================================================================================================

pub fn save_mpc_shares_db(path: &Path, shares: &HashMap<u64, Share>) -> io::Result<()> {
    let mut w = BinWriter::new();
    w.write_fixed(MPC_DB_MAGIC);
    w.write_u32(shares.len() as u32);
    let mut keys: Vec<u64> = shares.keys().copied().collect();
    keys.sort();
    for sid in keys {
        let s = &shares[&sid];
        w.write_u64(sid);
        w.write_u16(s.party_id as u16);
        w.write_u64(s.value.as_u64());
    }
    let mut bytes = w.into_bytes();
    let res = write_file_atomic(path, &bytes, true);
    zeroize_bytes(&mut bytes);
    res
}

pub fn load_mpc_shares_db(path: &Path) -> io::Result<HashMap<u64, Share>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let mut raw = fs::read(path)?;
    let res = (|| -> io::Result<HashMap<u64, Share>> {
        if raw.len() < 12 || &raw[0..8] != MPC_DB_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt mpc_shares.vcdb header",
            ));
        }
        let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let expected_len = count.checked_mul(18).and_then(|n| n.checked_add(12));
        if expected_len != Some(raw.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt mpc_shares.vcdb length",
            ));
        }
        let mut map = HashMap::with_capacity(count);
        let mut pos = 12;
        for _ in 0..count {
            let sid = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
            let party_id = u16::from_le_bytes(raw[pos + 8..pos + 10].try_into().unwrap()) as usize;
            let val_u64 = u64::from_le_bytes(raw[pos + 10..pos + 18].try_into().unwrap());
            if val_u64 >= GOLDILOCKS_MODULUS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-canonical Fp in mpc_shares.vcdb",
                ));
            }
            map.insert(
                sid,
                Share {
                    party_id,
                    value: Fp(val_u64),
                },
            );
            pos += 18;
        }
        Ok(map)
    })();
    zeroize_bytes(&mut raw);
    res
}

// =================================================================================================
// DiskOtpPad v0.5.1 — Exclusive flock, Pair-ID Two-Time-Pad Guard, Cursor-First Fsync,
// Headerless 256B RFC 8439 Poly1305, Non-Blocking Legitimate-MAC Verification (H4/H6/M7/B-C2)
// =================================================================================================

fn dark_poly1305_tag(
    poly_key: &[u8; 32],
    seq: u64,
    ciphertext: &[u8; DARK_BUCKET_PLAIN_LEN],
) -> [u8; 16] {
    // Fixed-length 248-byte MAC input: `seq_le(8) || ciphertext(240)`
    let mut mac_in = [0u8; 8 + DARK_BUCKET_PLAIN_LEN];
    mac_in[0..8].copy_from_slice(&seq.to_le_bytes());
    mac_in[8..].copy_from_slice(ciphertext);
    poly1305_mac(poly_key, &mac_in)
}

pub struct DiskOtpPad {
    path: PathBuf,
    file: File,
    direction: u8,
    seq: u64,
    cursor: u64,
    total_bytes: u64,
    pair_id: [u8; 16],
    consecutive_failures: u32,
}

impl DiskOtpPad {
    /// Forges a matched directed TX/RX OTP pair with a unique random 16-byte `pair_id`.
    /// IMPORTANT: A bidirectional node link MUST use TWO distinct pairs (`c2s` and `s2c`)
    /// so `node.tx_pad.pair_id() != node.rx_pad.pair_id()`.
    pub fn forge_directed_pair(
        tx_path: impl AsRef<Path>,
        rx_path: impl AsRef<Path>,
        key_bytes: usize,
    ) -> io::Result<()> {
        if tx_path.as_ref() == rx_path.as_ref() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TX and RX .vcpad paths must be distinct",
            ));
        }
        if key_bytes < DARK_SLOT_STRIDE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("OTP pad must hold at least 1 slot ({DARK_SLOT_STRIDE} bytes)"),
            ));
        }
        let mut pair_id = [0u8; 16];
        fill_raw_os_entropy(&mut pair_id)?;

        let mut entropy = vec![0u8; key_bytes];
        fill_raw_os_entropy(&mut entropy)?;

        let res_tx = Self::write_new_pad(tx_path.as_ref(), DIR_TX, &pair_id, &entropy);
        let res_rx = Self::write_new_pad(rx_path.as_ref(), DIR_RX, &pair_id, &entropy);
        zeroize_bytes(&mut entropy);
        res_tx?;
        res_rx?;
        Ok(())
    }

    fn write_new_pad(
        path: &Path,
        direction: u8,
        pair_id: &[u8; 16],
        key_material: &[u8],
    ) -> io::Result<()> {
        if let Some(p) = path.parent() {
            if !p.as_os_str().is_empty() {
                fs::create_dir_all(p)?;
            }
        }
        let mut f = create_file_with_perms(path, true)?;
        let mut hdr = [0u8; PAD_HEADER_LEN as usize];
        hdr[0..8].copy_from_slice(PAD_MAGIC);
        hdr[8] = direction;
        hdr[16..24].copy_from_slice(&0u64.to_le_bytes());
        hdr[24..32].copy_from_slice(&0u64.to_le_bytes());
        hdr[32..40].copy_from_slice(&(key_material.len() as u64).to_le_bytes());
        hdr[40..56].copy_from_slice(pair_id);
        f.write_all(&hdr)?;
        f.write_all(key_material)?;
        f.sync_all()?;
        sync_parent_dir(path)?;
        Ok(())
    }

    /// Opens an existing `.vcpad` with an exclusive non-blocking `flock` (M7) and strict header
    /// bounds validation (`file_len`, `cursor <= total_bytes`, `cursor == seq * DARK_SLOT_STRIDE`).
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        acquire_exclusive_flock(&file)?;

        let meta_len = file.metadata()?.len();
        if meta_len < PAD_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated .vcpad header",
            ));
        }
        let mut hdr = [0u8; PAD_HEADER_LEN as usize];
        file.read_exact(&mut hdr)?;
        if &hdr[0..8] != PAD_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid v0.5.1 .vcpad magic (expected VCPAD006)",
            ));
        }
        let direction = hdr[8];
        if direction != DIR_TX && direction != DIR_RX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt .vcpad direction tag",
            ));
        }
        let seq = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let cursor = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let total_bytes = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
        let pair_id: [u8; 16] = hdr[40..56].try_into().unwrap();

        let expected_min_len = PAD_HEADER_LEN
            .checked_add(total_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "total_bytes overflow"))?;
        if meta_len < expected_min_len || cursor > total_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt or truncated .vcpad payload length/cursor",
            ));
        }
        let expected_cursor = seq
            .checked_mul(DARK_SLOT_STRIDE as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "seq*stride overflow"))?;
        if cursor != expected_cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "inconsistent .vcpad header (cursor != seq * DARK_SLOT_STRIDE)",
            ));
        }

        // Crash recovery: if a previous crash occurred between cursor `fsync` and zero-wipe,
        // scrub any residual non-zero bytes in `[0..cursor]` immediately on open!
        if cursor > 0 {
            file.seek(SeekFrom::Start(PAD_HEADER_LEN))?;
            let mut rem = cursor;
            let mut buf = [0u8; 4096];
            let mut need_wipe = false;
            while rem > 0 {
                let n = (rem as usize).min(buf.len());
                file.read_exact(&mut buf[..n])?;
                if buf[..n].iter().any(|&b| b != 0) {
                    need_wipe = true;
                    break;
                }
                rem -= n as u64;
            }
            zeroize_bytes(&mut buf);
            if need_wipe {
                file.seek(SeekFrom::Start(PAD_HEADER_LEN))?;
                let zeros = [0u8; 4096];
                let mut left = cursor;
                while left > 0 {
                    let n = (left as usize).min(zeros.len());
                    file.write_all(&zeros[..n])?;
                    left -= n as u64;
                }
                file.sync_all()?;
            }
        }

        Ok(Self {
            path,
            file,
            direction,
            seq,
            cursor,
            total_bytes,
            pair_id,
            consecutive_failures: 0,
        })
    }

    /// Validates that `tx` and `rx` wired into ONE endpoint have opposite directions (`DIR_TX` / `DIR_RX`)
    /// AND strictly DIFFERENT `pair_id`s (defeating the H4 two-time pad misconfiguration!).
    pub fn validate_endpoint_pads(tx: &DiskOtpPad, rx: &DiskOtpPad) -> Result<(), OtpError> {
        if tx.direction != DIR_TX || rx.direction != DIR_RX {
            return Err(OtpError::DirectionMismatch);
        }
        if tx.pair_id == rx.pair_id {
            return Err(OtpError::SamePairIdTwoTimePad);
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn direction(&self) -> u8 {
        self.direction
    }

    pub fn pair_id(&self) -> [u8; 16] {
        self.pair_id
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn remaining_bytes(&self) -> usize {
        self.total_bytes.saturating_sub(self.cursor) as usize
    }

    pub fn burned_bytes(&self) -> usize {
        self.cursor as usize
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes as usize
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    fn peek_at(&mut self, cursor: u64, buf: &mut [u8]) -> Result<(), OtpError> {
        let end = cursor.saturating_add(buf.len() as u64);
        if end > self.total_bytes {
            return Err(OtpError::TapeExhausted {
                needed: buf.len(),
                remaining: self.total_bytes.saturating_sub(cursor) as usize,
            });
        }
        self.file
            .seek(SeekFrom::Start(PAD_HEADER_LEN + cursor))
            .map_err(|_| OtpError::IoFailure)?;
        self.file.read_exact(buf).map_err(|_| OtpError::IoFailure)?;
        Ok(())
    }

    fn zero_wipe_range(&mut self, start_cursor: u64, end_cursor: u64) -> Result<(), OtpError> {
        if end_cursor <= start_cursor {
            return Ok(());
        }
        let len = (end_cursor - start_cursor) as usize;
        let zeros = vec![0u8; len];
        self.file
            .seek(SeekFrom::Start(PAD_HEADER_LEN + start_cursor))
            .map_err(|_| OtpError::IoFailure)?;
        self.file.write_all(&zeros).map_err(|_| OtpError::IoFailure)?;
        self.file.sync_all().map_err(|_| OtpError::IoFailure)?;
        Ok(())
    }

    /// Writes `[seq_le(8) || cursor_le(8)]` in a single 16-byte write and propagates `sync_all()` errors!
    fn flush_header_fsync(&mut self) -> Result<(), OtpError> {
        let mut hdr16 = [0u8; 16];
        hdr16[0..8].copy_from_slice(&self.seq.to_le_bytes());
        hdr16[8..16].copy_from_slice(&self.cursor.to_le_bytes());
        self.file
            .seek(SeekFrom::Start(16))
            .map_err(|_| OtpError::IoFailure)?;
        self.file.write_all(&hdr16).map_err(|_| OtpError::IoFailure)?;
        self.file.sync_all().map_err(|_| OtpError::IoFailure)?;
        Ok(())
    }

    /// Sender path (`M7` / `B-C2`):
    /// Encrypts a fixed 240-byte bucket into a headerless 256-byte wire frame (`[240B ct || 16B tag]`),
    /// skipping any `clamped_r == 0` slot, committing & fsyncing the new cursor FIRST (fail-closed
    /// on any I/O error -> zero key reuse!), THEN zero-wiping consumed slot(s) + fsync, THEN returning
    /// `(used_seq, wire)`. Retries MUST re-send the exact returned `[u8; 256]`!
    pub fn encrypt_bucket_fsync_before_send(
        &mut self,
        plaintext: &[u8; DARK_BUCKET_PLAIN_LEN],
    ) -> Result<(u64, [u8; DARK_BUCKET_WIRE_LEN]), OtpError> {
        if self.direction != DIR_TX {
            return Err(OtpError::DirectionMismatch);
        }

        let start_cursor = self.cursor;
        let mut cand_seq = self.seq;
        let mut cand_cursor = self.cursor;
        let mut slot = [0u8; DARK_SLOT_STRIDE];
        let mut poly_key = [0u8; DARK_SLOT_KEY_BYTES];
        let used_seq;

        loop {
            if let Err(e) = self.peek_at(cand_cursor, &mut slot) {
                zeroize_bytes(&mut slot);
                zeroize_bytes(&mut poly_key);
                return Err(e);
            }
            poly_key.copy_from_slice(&slot[..DARK_SLOT_KEY_BYTES]);
            let cur_seq = cand_seq;
            cand_seq += 1;
            cand_cursor += DARK_SLOT_STRIDE as u64;
            if poly1305_clamped_r_is_zero(&poly_key) {
                zeroize_bytes(&mut poly_key);
                continue; // deterministic r==0 skip on both sides
            }
            used_seq = cur_seq;
            break;
        }

        let mut ct = [0u8; DARK_BUCKET_PLAIN_LEN];
        for i in 0..DARK_BUCKET_PLAIN_LEN {
            ct[i] = plaintext[i] ^ slot[DARK_SLOT_KEY_BYTES + i];
        }
        let tag = dark_poly1305_tag(&poly_key, used_seq, &ct);

        zeroize_bytes(&mut slot);
        zeroize_bytes(&mut poly_key);

        // Step 1 (M7): Persist & fsync new (seq, cursor) BEFORE wiping or emitting wire bytes!
        // If power fails after this fsync, the slot is permanently skipped and can NEVER be reused.
        let prev_seq = self.seq;
        let prev_cursor = self.cursor;
        self.seq = cand_seq;
        self.cursor = cand_cursor;
        if let Err(e) = self.flush_header_fsync() {
            self.seq = prev_seq;
            self.cursor = prev_cursor;
            zeroize_bytes(&mut ct);
            return Err(e);
        }
        // Step 2: Best-effort fail-closed zero-wipe of consumed bytes on disk + fsync.
        if let Err(e) = self.zero_wipe_range(start_cursor, cand_cursor) {
            zeroize_bytes(&mut ct);
            return Err(e);
        }

        let mut wire = [0u8; DARK_BUCKET_WIRE_LEN];
        wire[..DARK_BUCKET_PLAIN_LEN].copy_from_slice(&ct);
        wire[DARK_BUCKET_PLAIN_LEN..].copy_from_slice(&tag);
        Ok((used_seq, wire))
    }

    /// Receiver step 1 (`H6` / `N3` / `N4` / `M8`):
    /// Read-only MAC-before-burn verification.
    /// - **NEVER blocks a legitimate current-slot packet (`H6`):** ALWAYS checks the next valid
    ///   expected slot `self.seq` (1 Poly1305 tag = ~0.3 us) even when `in_backoff == true`!
    /// - When `in_backoff == false`, scans up to `MAX_SKIP_WINDOW` (32) forward valid slots for
    ///   dropped-frame auto-resync; when `in_backoff == true`, only the 1 expected slot is checked
    ///   (throttling forward-scan CPU under junk floods without EVER locking out the owner!).
    /// - Returns `Ok((used_seq, next_seq, next_cursor, plain))` without burning disk yet.
    pub fn peek_verify_window(
        &mut self,
        wire: &[u8; DARK_BUCKET_WIRE_LEN],
        in_backoff: bool,
    ) -> Result<(u64, u64, u64, [u8; DARK_BUCKET_PLAIN_LEN]), OtpError> {
        if self.direction != DIR_RX {
            return Err(OtpError::DirectionMismatch);
        }

        let mut ct = [0u8; DARK_BUCKET_PLAIN_LEN];
        ct.copy_from_slice(&wire[..DARK_BUCKET_PLAIN_LEN]);
        let mut wire_tag = [0u8; 16];
        wire_tag.copy_from_slice(&wire[DARK_BUCKET_PLAIN_LEN..]);

        let max_valid_to_check = if in_backoff { 0 } else { MAX_SKIP_WINDOW };
        let mut cand_seq = self.seq;
        let mut cand_cursor = self.cursor;
        let mut valid_slots_checked = 0usize;
        let mut slot = [0u8; DARK_SLOT_STRIDE];
        let mut poly_key = [0u8; DARK_SLOT_KEY_BYTES];

        while valid_slots_checked <= max_valid_to_check {
            if cand_cursor + (DARK_SLOT_STRIDE as u64) > self.total_bytes {
                break;
            }
            if let Err(e) = self.peek_at(cand_cursor, &mut slot) {
                zeroize_bytes(&mut slot);
                zeroize_bytes(&mut poly_key);
                return Err(e);
            }
            poly_key.copy_from_slice(&slot[..DARK_SLOT_KEY_BYTES]);
            let next_cursor = cand_cursor + DARK_SLOT_STRIDE as u64;

            if poly1305_clamped_r_is_zero(&poly_key) {
                zeroize_bytes(&mut poly_key);
                cand_seq += 1;
                cand_cursor = next_cursor;
                continue;
            }

            let expected_tag = dark_poly1305_tag(&poly_key, cand_seq, &ct);
            zeroize_bytes(&mut poly_key);

            if ct_eq_16(&expected_tag, &wire_tag) {
                let mut plain = [0u8; DARK_BUCKET_PLAIN_LEN];
                for i in 0..DARK_BUCKET_PLAIN_LEN {
                    plain[i] = ct[i] ^ slot[DARK_SLOT_KEY_BYTES + i];
                }
                zeroize_bytes(&mut slot);
                self.consecutive_failures = 0;
                return Ok((cand_seq, cand_seq + 1, next_cursor, plain));
            }

            valid_slots_checked += 1;
            cand_seq += 1;
            cand_cursor = next_cursor;
        }

        zeroize_bytes(&mut slot);
        zeroize_bytes(&mut poly_key);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        Err(OtpError::MacForgeryDetected)
    }

    /// Receiver step 2 (`M7` / `B-C2`):
    /// Called AFTER request handling succeeds — commits new `(seq, cursor)` with `fsync` FIRST,
    /// THEN zero-wipes all consumed & skipped slots `[old_cursor .. next_cursor]` + `fsync`!
    pub fn commit_rx_up_to(&mut self, next_seq: u64, next_cursor: u64) -> Result<(), OtpError> {
        let old_seq = self.seq;
        let old_cursor = self.cursor;
        self.seq = next_seq;
        self.cursor = next_cursor;
        if let Err(e) = self.flush_header_fsync() {
            self.seq = old_seq;
            self.cursor = old_cursor;
            return Err(e);
        }
        self.zero_wipe_range(old_cursor, next_cursor)?;
        Ok(())
    }
}

// =================================================================================================
// Persistent Pending Dark Frame Outbox (H5) & Receiver Reply Cache (B-M3)
// =================================================================================================

/// Persists an encrypted 256B Dark Plane frame + its `msg_hash` & `req_seq` on disk (`0o600`, atomic)
/// BEFORE sending over TCP so retries across timeouts or crashes ALWAYS re-send the EXACT SAME
/// 256 bytes, while a different message fails closed instead of silently transmitting stale bytes (`H5` / `H-NEW-1`)!
pub fn save_pending_dark_frame(
    path: &Path,
    msg_hash: &[u8; 32],
    req_seq: u64,
    wire: &[u8; DARK_BUCKET_WIRE_LEN],
) -> io::Result<()> {
    let mut buf = [0u8; 8 + 32 + 8 + DARK_BUCKET_WIRE_LEN];
    buf[0..8].copy_from_slice(PENDING_DARK_MAGIC);
    buf[8..40].copy_from_slice(msg_hash);
    buf[40..48].copy_from_slice(&req_seq.to_le_bytes());
    buf[48..].copy_from_slice(wire);
    write_file_atomic(path, &buf, true)
}

pub fn load_pending_dark_frame(
    path: &Path,
) -> io::Result<Option<([u8; 32], u64, [u8; DARK_BUCKET_WIRE_LEN])>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(path)?;
    if raw.len() != 48 + DARK_BUCKET_WIRE_LEN || &raw[0..8] != PENDING_DARK_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt pending dark frame file",
        ));
    }
    let msg_hash: [u8; 32] = raw[8..40].try_into().unwrap();
    let req_seq = u64::from_le_bytes(raw[40..48].try_into().unwrap());
    let wire: [u8; DARK_BUCKET_WIRE_LEN] = raw[48..].try_into().unwrap();
    Ok(Some((msg_hash, req_seq, wire)))
}

pub fn clear_pending_dark_frame(path: &Path) -> io::Result<()> {
    if path.exists() {
        fs::remove_file(path)?;
        sync_parent_dir(path)?;
    }
    Ok(())
}

/// Persists receiver's last accepted Dark frame `(sha3_256(req_wire), reply_wire)` (`0o600`, atomic)
/// so duplicate exact-byte retries survive even a server crash right after RX commit!
pub fn save_dark_rx_cache(
    path: &Path,
    req_hash: &[u8; 32],
    reply_wire: &[u8; DARK_BUCKET_WIRE_LEN],
) -> io::Result<()> {
    let mut buf = [0u8; 8 + 32 + DARK_BUCKET_WIRE_LEN];
    buf[0..8].copy_from_slice(DARK_RX_CACHE_MAGIC);
    buf[8..40].copy_from_slice(req_hash);
    buf[40..].copy_from_slice(reply_wire);
    write_file_atomic(path, &buf, true)
}

pub fn load_dark_rx_cache(
    path: &Path,
) -> io::Result<Option<([u8; 32], [u8; DARK_BUCKET_WIRE_LEN])>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(path)?;
    if raw.len() != 40 + DARK_BUCKET_WIRE_LEN || &raw[0..8] != DARK_RX_CACHE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt dark_rx_cache.vcbin",
        ));
    }
    let h: [u8; 32] = raw[8..40].try_into().unwrap();
    let w: [u8; DARK_BUCKET_WIRE_LEN] = raw[40..].try_into().unwrap();
    Ok(Some((h, w)))
}

// =================================================================================================
// Persistent Wallet Note Receipts (`wallet_notes.vcdb`, 0o600 — Low #1)
// =================================================================================================

pub fn save_wallet_notes(path: &Path, notes: &[(Hash512, u64, [u8; 32])]) -> io::Result<()> {
    let mut w = BinWriter::new();
    w.write_fixed(WALLET_NOTES_MAGIC);
    w.write_u32(notes.len() as u32);
    for (nid, val, salt) in notes {
        w.write_fixed(&nid.0);
        w.write_u64(*val);
        w.write_fixed(salt);
    }
    let mut bytes = w.into_bytes();
    let res = write_file_atomic(path, &bytes, true);
    zeroize_bytes(&mut bytes);
    res
}

pub fn load_wallet_notes(path: &Path) -> io::Result<Vec<(Hash512, u64, [u8; 32])>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut raw = fs::read(path)?;
    let res = (|| -> io::Result<Vec<(Hash512, u64, [u8; 32])>> {
        if raw.len() < 12 || &raw[0..8] != WALLET_NOTES_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt wallet_notes.vcdb header",
            ));
        }
        let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let expected_len = count.checked_mul(104).and_then(|n| n.checked_add(12));
        if expected_len != Some(raw.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt wallet_notes.vcdb length",
            ));
        }
        let mut out = Vec::with_capacity(count);
        let mut pos = 12;
        for _ in 0..count {
            let nid = Hash512(raw[pos..pos + 64].try_into().unwrap());
            let val = u64::from_le_bytes(raw[pos + 64..pos + 72].try_into().unwrap());
            let salt: [u8; 32] = raw[pos + 72..pos + 104].try_into().unwrap();
            out.push((nid, val, salt));
            pos += 104;
        }
        Ok(out)
    })();
    zeroize_bytes(&mut raw);
    res
}

// =================================================================================================
// Hot XMSS Account Capsule (`operator.vckey`) + Public Tree Cache (`operator.xmsscache`)
// + Pending Cell Outbox (`pending_cell.vcbin`)
// =================================================================================================

fn xmss_cache_path(capsule_path: &Path) -> PathBuf {
    capsule_path.with_extension("xmsscache")
}

/// Persists ONLY the HOT XMSS Account Capsule (`0o600`, atomic `open(0o600)->fsync->rename->dir fsync`,
/// protected by an 8-byte SHA3-256 integrity checksum) AND caches public XMSS nodes in `<capsule>.xmsscache`!
pub fn save_hot_continuum_capsule(
    path: impl AsRef<Path>,
    c: &HashRatchetContinuum,
) -> io::Result<()> {
    assert!(
        !c.has_hot_cold_root(),
        "SECURITY INVARIANT VIOLATION: shatter & wipe cold SLH-DSA root before persisting hot capsule!"
    );
    let path = path.as_ref();
    let (
        label,
        cold_pk,
        cold_prf_hash,
        epoch,
        tree_epoch,
        active_root,
        mut active_sk_seed,
        next_leaf_idx,
        next_rollover_leaf_idx,
    ) = c.export_hot_persisted();

    let mut w = BinWriter::new();
    w.write_fixed(HOT_CAPSULE_MAGIC);
    w.write_str(&label);
    encode_slh_pk(&mut w, &cold_pk);
    w.write_fixed(&cold_prf_hash);
    w.write_u64(epoch);
    w.write_u64(tree_epoch);
    encode_xmss_root(&mut w, &active_root);
    w.write_fixed(&active_sk_seed);
    w.write_u32(next_leaf_idx);
    w.write_u32(next_rollover_leaf_idx);
    zeroize_bytes(&mut active_sk_seed);
    let mut data = w.into_bytes();
    let chk = record_checksum(b"VC-HOT-CHK-V7", &data);
    data.extend_from_slice(&chk);
    let res = write_file_atomic(path, &data, true);
    zeroize_bytes(&mut data);
    res?;

    let cache_p = xmss_cache_path(path);
    let mut cw = Vec::with_capacity(8 + 16 + 4 + c.tree_cache.len() * N);
    cw.extend_from_slice(XMSS_CACHE_MAGIC);
    cw.extend_from_slice(&active_root.root);
    cw.extend_from_slice(&(c.tree_cache.len() as u32).to_le_bytes());
    for node in &c.tree_cache {
        cw.extend_from_slice(node);
    }
    write_file_atomic(&cache_p, &cw, false)?;
    Ok(())
}

/// Loads and checksum-verifies a HOT XMSS Account Capsule (and its public `.xmsscache` if valid).
pub fn load_hot_continuum_capsule(path: impl AsRef<Path>) -> io::Result<HashRatchetContinuum> {
    let path = path.as_ref();
    let mut bytes = fs::read(path)?;
    if bytes.len() < 16 {
        zeroize_bytes(&mut bytes);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated hot continuum capsule",
        ));
    }
    if &bytes[0..8] == b"VCHOT005" {
        zeroize_bytes(&mut bytes);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "legacy v0.5 operator.vckey format detected (v0.5.2 requires VCHOT007 with checksum; start fresh or recover)",
        ));
    }
    let split = bytes.len() - 8;
    let expected_chk = record_checksum(b"VC-HOT-CHK-V7", &bytes[..split]);
    if bytes[split..] != expected_chk {
        zeroize_bytes(&mut bytes);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "checksum mismatch (corrupt operator.vckey)",
        ));
    }
    let mut r = BinReader::new(&bytes[..split]);
    let magic = r
        .read_fixed::<8>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    if &magic != HOT_CAPSULE_MAGIC {
        zeroize_bytes(&mut bytes);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid v0.5.2 hot continuum capsule magic",
        ));
    }

    let parsed = (|| -> Result<_, crate::codec::CodecError> {
        let label = r.read_str()?;
        let cold_pk = decode_slh_pk(&mut r)?;
        let cold_prf_hash = r.read_fixed::<32>()?;
        let epoch = r.read_u64()?;
        let tree_epoch = r.read_u64()?;
        let active_root = decode_xmss_root(&mut r)?;
        let active_sk_seed = r.read_fixed::<N>()?;
        let next_leaf_idx = r.read_u32()?;
        let next_rollover_leaf_idx = r.read_u32()?;
        r.finish()?;
        Ok((
            label,
            cold_pk,
            cold_prf_hash,
            epoch,
            tree_epoch,
            active_root,
            active_sk_seed,
            next_leaf_idx,
            next_rollover_leaf_idx,
        ))
    })();
    zeroize_bytes(&mut bytes);
    let (
        label,
        cold_pk,
        cold_prf_hash,
        epoch,
        tree_epoch,
        active_root,
        mut active_sk_seed,
        next_leaf_idx,
        next_rollover_leaf_idx,
    ) = parsed.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;

    let cached = load_xmss_cache(&xmss_cache_path(path), &active_root.root);

    let cont = HashRatchetContinuum::from_hot_persisted(
        label,
        cold_pk,
        cold_prf_hash,
        epoch,
        tree_epoch,
        active_root,
        active_sk_seed,
        next_leaf_idx,
        next_rollover_leaf_idx,
        cached,
    );
    zeroize_bytes(&mut active_sk_seed);
    Ok(cont)
}

fn load_xmss_cache(path: &Path, expected_root: &[u8; N]) -> Option<Vec<[u8; N]>> {
    let raw = fs::read(path).ok()?;
    if raw.len() < 28 || &raw[0..8] != XMSS_CACHE_MAGIC {
        return None;
    }
    if &raw[8..24] != expected_root {
        return None;
    }
    let cnt = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
    if cnt.checked_mul(N).and_then(|n| n.checked_add(28)) != Some(raw.len()) {
        return None;
    }
    let mut nodes = Vec::with_capacity(cnt);
    for i in 0..cnt {
        let off = 28 + i * N;
        nodes.push(raw[off..off + N].try_into().unwrap());
    }
    Some(nodes)
}

/// Saves a signed pending cell atomically (`fsync` + dir `fsync`) BEFORE sending over TCP.
pub fn save_pending_cell(path: impl AsRef<Path>, cell: &CausalCell) -> io::Result<()> {
    let bytes = encode_cell(cell);
    write_file_atomic(path.as_ref(), &bytes, true)
}

pub fn load_pending_cell(path: impl AsRef<Path>) -> io::Result<Option<CausalCell>> {
    let p = path.as_ref();
    if !p.exists() {
        return Ok(None);
    }
    let bytes = fs::read(p)?;
    let cell = decode_cell(&bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    Ok(Some(cell))
}

pub fn clear_pending_cell(path: impl AsRef<Path>) -> io::Result<()> {
    let p = path.as_ref();
    if p.exists() {
        fs::remove_file(p)?;
        sync_parent_dir(p)?;
    }
    Ok(())
}

/// Persists a `PreparedRolloverTree` (`0o600`, atomic) + `(initial_next_leaf, expected_post_epoch)`
/// BEFORE submitting `TreeRollover` or `ColdRootRecovery`, so timeout/crash never loses `new_sk_seed`
/// or double-counts `epoch` (`H-NEW-3` / `W2`)!
pub fn save_pending_rollover_tree(
    path: impl AsRef<Path>,
    tree: &PreparedRolloverTree,
    initial_next_leaf: u32,
    expected_post_epoch: u64,
) -> io::Result<()> {
    let mut w = BinWriter::new();
    w.write_fixed(PENDING_TREE_MAGIC);
    w.write_u64(tree.new_tree_epoch);
    encode_xmss_root(&mut w, &tree.new_root);
    w.write_fixed(&tree.new_sk_seed);
    w.write_u32(initial_next_leaf);
    w.write_u64(expected_post_epoch);
    let mut bytes = w.into_bytes();
    let res = write_file_atomic(path.as_ref(), &bytes, true);
    zeroize_bytes(&mut bytes);
    res
}

pub fn load_pending_rollover_tree(
    path: impl AsRef<Path>,
) -> io::Result<Option<(PreparedRolloverTree, u32, u64)>> {
    let p = path.as_ref();
    if !p.exists() {
        return Ok(None);
    }
    let mut raw = fs::read(p)?;
    let parsed = (|| -> io::Result<(PreparedRolloverTree, u32, u64)> {
        let mut r = BinReader::new(&raw);
        let magic = r
            .read_fixed::<8>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        if &magic != PENDING_TREE_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt pending_tree.vcsec magic",
            ));
        }
        let new_tree_epoch = r
            .read_u64()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let new_root = decode_xmss_root(&mut r)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let new_sk_seed = r
            .read_fixed::<N>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let initial_next_leaf = r
            .read_u32()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let expected_post_epoch = r
            .read_u64()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        r.finish()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let new_cache = xmss_account_build_cache(
            &new_sk_seed,
            &new_root.pk_seed,
            new_tree_epoch,
            new_root.height,
        );
        if new_cache[1] != new_root.root {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pending_tree.vcsec root mismatch",
            ));
        }
        Ok((
            PreparedRolloverTree {
                new_tree_epoch,
                new_root,
                new_sk_seed,
                new_cache,
            },
            initial_next_leaf,
            expected_post_epoch,
        ))
    })();
    zeroize_bytes(&mut raw);
    parsed.map(Some)
}

pub fn clear_pending_rollover_tree(path: impl AsRef<Path>) -> io::Result<()> {
    clear_pending_cell(path)
}

// =================================================================================================
// Append-Only Checksummed Finalized Lattice Journal (`lattice.vclog`, torn-tail safe — M5)
// =================================================================================================

fn truncate_torn_tail(path: &Path, good_len: u64) -> io::Result<()> {
    let f = OpenOptions::new().write(true).open(path)?;
    f.set_len(good_len)?;
    f.sync_all()?;
    Ok(())
}

pub struct LatticeLog {
    path: PathBuf,
}

impl LatticeLog {
    pub fn open_or_create(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            if !p.as_os_str().is_empty() {
                fs::create_dir_all(p)?;
            }
        }
        if !path.exists() {
            let mut f = File::create(&path)?;
            f.write_all(LOG_MAGIC)?;
            f.sync_all()?;
            sync_parent_dir(&path)?;
        }
        Ok(Self { path })
    }

    pub fn append_finalized(&self, cell: &CausalCell, cert: &QuorumCert) -> io::Result<()> {
        let encoded = encode_finalized_entry(cell, cert);
        let len_u32 = u32::try_from(encoded.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "log record exceeds u32"))?;
        let hdr_chk = record_header_checksum(b"VC-LOG-HDR-V7", len_u32);
        let chk = record_checksum(b"VC-LOG-CHK-V7", &encoded);
        let mut f = OpenOptions::new().append(true).open(&self.path)?;
        f.write_all(&len_u32.to_le_bytes())?;
        f.write_all(&hdr_chk)?;
        f.write_all(&chk)?;
        f.write_all(&encoded)?;
        f.sync_data()?;
        Ok(())
    }

    /// Loads all finalized `(CausalCell, QuorumCert)` entries.
    /// - Safely truncates an incomplete trailing record caused by mid-write crash (`M5`).
    /// - Fails FATALLY on header corruption, `len` bitflip (`hdr_chk`), body checksum mismatch,
    ///   or invalid record encoding (`M-NEW-3`)!
    pub fn load_all(&self) -> io::Result<Vec<(CausalCell, QuorumCert)>> {
        let raw = fs::read(&self.path)?;
        if raw.len() < 8 || &raw[0..8] != LOG_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt v0.5.1 lattice.vclog header",
            ));
        }
        let mut entries = Vec::new();
        let mut pos = 8usize;
        while pos < raw.len() {
            let rec_start = pos;
            if pos + 16 > raw.len() || raw[pos..].iter().all(|&b| b == 0) {
                // Incomplete trailing header or zero-filled unwritten tail from mid-write crash!
                truncate_torn_tail(&self.path, rec_start as u64)?;
                break;
            }
            let len_u32 = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            let stored_hdr_chk: [u8; 4] = raw[pos + 4..pos + 8].try_into().unwrap();
            let stored_chk: [u8; 8] = raw[pos + 8..pos + 16].try_into().unwrap();
            if stored_hdr_chk != record_header_checksum(b"VC-LOG-HDR-V7", len_u32) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header checksum mismatch (corrupt record length) in lattice.vclog",
                ));
            }
            let len = len_u32 as usize;
            pos += 16;
            if pos.checked_add(len).is_none_or(|end| end > raw.len()) {
                // Authentic `len` header with incomplete trailing body -> genuine mid-write torn tail!
                truncate_torn_tail(&self.path, rec_start as u64)?;
                break;
            }
            let body = &raw[pos..pos + len];
            let expected_chk = record_checksum(b"VC-LOG-CHK-V7", body);
            if stored_chk != expected_chk {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "checksum mismatch (corrupt record) in lattice.vclog",
                ));
            }
            let entry = decode_finalized_entry(body)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
            entries.push(entry);
            pos += len;
        }
        Ok(entries)
    }
}

// =================================================================================================
// Checksummed Consensus Write-Ahead Log (`consensus.vcwal`, torn-tail safe + compactable — K3/M5/H1)
// =================================================================================================

#[derive(Clone, Debug)]
pub enum WalRecord {
    StageCell(CausalCell),
    OwnAttestation(SectorAttestation),
    CommitFinalized(Hash512),
    /// Single-fsync WAL record staging an entire personal batch (`1..=64` cells) before signing!
    StageBatch(Vec<CausalCell>),
    /// Single-fsync WAL record persisting all inclusion proofs from 1 signed personal batch!
    OwnBatchProofs(Vec<SectorAttestation>),
}

fn encode_wal_record_body(rec: &WalRecord) -> Vec<u8> {
    let mut w = BinWriter::new();
    match rec {
        WalRecord::StageCell(c) => {
            w.write_u8(1);
            encode_cell_into(&mut w, c);
        }
        WalRecord::OwnAttestation(att) => {
            w.write_u8(2);
            encode_attestation_into(&mut w, att);
        }
        WalRecord::CommitFinalized(cid) => {
            w.write_u8(3);
            w.write_fixed(&cid.0);
        }
        WalRecord::StageBatch(cells) => {
            w.write_u8(4);
            w.write_u32(cells.len() as u32);
            for c in cells {
                encode_cell_into(&mut w, c);
            }
        }
        WalRecord::OwnBatchProofs(proofs) => {
            w.write_u8(5);
            w.write_u32(proofs.len() as u32);
            for p in proofs {
                encode_attestation_into(&mut w, p);
            }
        }
    }
    w.into_bytes()
}

pub struct ConsensusWal {
    path: PathBuf,
}

impl ConsensusWal {
    pub fn open_or_create(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            if !p.as_os_str().is_empty() {
                fs::create_dir_all(p)?;
            }
        }
        if !path.exists() {
            let mut f = File::create(&path)?;
            f.write_all(WAL_MAGIC)?;
            f.sync_all()?;
            sync_parent_dir(&path)?;
        }
        Ok(Self { path })
    }

    /// Appends a checksummed WAL record and calls `sync_all()` STRICTLY BEFORE returning!
    pub fn append_and_sync(&self, rec: &WalRecord) -> io::Result<()> {
        let body = encode_wal_record_body(rec);
        let len_u32 = u32::try_from(body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "WAL record exceeds u32"))?;
        let hdr_chk = record_header_checksum(b"VC-WAL-HDR-V7", len_u32);
        let chk = record_checksum(b"VC-WAL-CHK-V7", &body);
        let mut f = OpenOptions::new().append(true).open(&self.path)?;
        f.write_all(&len_u32.to_le_bytes())?;
        f.write_all(&hdr_chk)?;
        f.write_all(&chk)?;
        f.write_all(&body)?;
        f.sync_all()?;
        Ok(())
    }

    /// Atomically compacts `consensus.vcwal` to contain ONLY still-active unfinalized staged cells
    /// and their own attestations (prevents unbounded WAL growth & removes superseded forks — H1/M11).
    pub fn compact_active(
        &self,
        staged_cells: &[CausalCell],
        own_atts: &[SectorAttestation],
    ) -> io::Result<()> {
        let mut out = Vec::new();
        out.extend_from_slice(WAL_MAGIC);
        let append_rec = |buf: &mut Vec<u8>, rec: &WalRecord| -> io::Result<()> {
            let body = encode_wal_record_body(rec);
            let len_u32 = u32::try_from(body.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "WAL record exceeds u32")
            })?;
            let hdr_chk = record_header_checksum(b"VC-WAL-HDR-V7", len_u32);
            let chk = record_checksum(b"VC-WAL-CHK-V7", &body);
            buf.extend_from_slice(&len_u32.to_le_bytes());
            buf.extend_from_slice(&hdr_chk);
            buf.extend_from_slice(&chk);
            buf.extend_from_slice(&body);
            Ok(())
        };
        for c in staged_cells {
            append_rec(&mut out, &WalRecord::StageCell(c.clone()))?;
        }
        for att in own_atts {
            append_rec(&mut out, &WalRecord::OwnAttestation(att.clone()))?;
        }
        write_file_atomic(&self.path, &out, false)
    }

    /// Loads all checksummed WAL records.
    /// - Safely truncates an incomplete trailing record from mid-write crash (`M5`).
    /// - Fails FATALLY on header corruption, `len` bitflip (`hdr_chk`), body checksum mismatch,
    ///   or invalid record encoding (`M-NEW-3`)!
    pub fn load_all(&self) -> io::Result<Vec<WalRecord>> {
        let raw = fs::read(&self.path)?;
        if raw.len() < 8 || &raw[0..8] != WAL_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt v0.5.1 consensus.vcwal header",
            ));
        }
        let mut out = Vec::new();
        let mut pos = 8usize;
        while pos < raw.len() {
            let rec_start = pos;
            if pos + 16 > raw.len() || raw[pos..].iter().all(|&b| b == 0) {
                truncate_torn_tail(&self.path, rec_start as u64)?;
                break;
            }
            let len_u32 = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            let stored_hdr_chk: [u8; 4] = raw[pos + 4..pos + 8].try_into().unwrap();
            let stored_chk: [u8; 8] = raw[pos + 8..pos + 16].try_into().unwrap();
            if stored_hdr_chk != record_header_checksum(b"VC-WAL-HDR-V7", len_u32) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header checksum mismatch (corrupt record length) in consensus.vcwal",
                ));
            }
            let len = len_u32 as usize;
            pos += 16;
            if pos.checked_add(len).is_none_or(|end| end > raw.len()) {
                truncate_torn_tail(&self.path, rec_start as u64)?;
                break;
            }
            let body = &raw[pos..pos + len];
            let expected_chk = record_checksum(b"VC-WAL-CHK-V7", body);
            if stored_chk != expected_chk {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "checksum mismatch (corrupt record) in consensus.vcwal",
                ));
            }
            let mut r = BinReader::new(body);
            let tag = r
                .read_u8()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
            let rec = match tag {
                1 => WalRecord::StageCell(
                    decode_cell_from(&mut r)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?,
                ),
                2 => WalRecord::OwnAttestation(
                    decode_attestation_from(&mut r)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?,
                ),
                3 => WalRecord::CommitFinalized(Hash512(
                    r.read_fixed::<64>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?,
                )),
                4 => {
                    let n = r
                        .read_u32()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?
                        as usize;
                    if n == 0 || n > MAX_BATCH_CELLS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "StageBatch count exceeds MAX_BATCH_CELLS",
                        ));
                    }
                    let mut cells = Vec::with_capacity(n);
                    for _ in 0..n {
                        cells.push(decode_cell_from(&mut r).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
                        })?);
                    }
                    WalRecord::StageBatch(cells)
                }
                5 => {
                    let n = r
                        .read_u32()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?
                        as usize;
                    if n == 0 || n > MAX_BATCH_CELLS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "OwnBatchProofs count exceeds MAX_BATCH_CELLS",
                        ));
                    }
                    let mut proofs = Vec::with_capacity(n);
                    for _ in 0..n {
                        proofs.push(decode_attestation_from(&mut r).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
                        })?);
                    }
                    WalRecord::OwnBatchProofs(proofs)
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid record tag in consensus.vcwal",
                    ));
                }
            };
            r.finish()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
            out.push(rec);
            pos += len;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lc_minicrypt::slh_dsa::slh_verify_pure;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn h4_h6_m7_headerless_poly1305_pair_guard_flock_backoff_and_resync() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-store-v51-test-{stamp}"));
        let tx_p = dir.join("c2s_tx.vcpad");
        let rx_p = dir.join("c2s_rx.vcpad");
        let s2c_tx_p = dir.join("s2c_tx.vcpad");
        let s2c_rx_p = dir.join("s2c_rx.vcpad");

        DiskOtpPad::forge_directed_pair(&tx_p, &rx_p, 8192).unwrap();
        DiskOtpPad::forge_directed_pair(&s2c_tx_p, &s2c_rx_p, 8192).unwrap();

        let mut tx = DiskOtpPad::open(&tx_p).unwrap();
        let mut rx = DiskOtpPad::open(&rx_p).unwrap();
        let s2c_tx = DiskOtpPad::open(&s2c_tx_p).unwrap();

        // H4: Wiring TX & RX from the SAME pair into one endpoint MUST be rejected!
        assert_eq!(
            DiskOtpPad::validate_endpoint_pads(&tx, &rx),
            Err(OtpError::SamePairIdTwoTimePad)
        );
        // Distinct pairs with correct directions pass!
        assert!(DiskOtpPad::validate_endpoint_pads(&s2c_tx, &rx).is_ok());

        // M7: Exclusive flock MUST reject opening the exact same .vcpad twice concurrently!
        #[cfg(unix)]
        {
            assert!(
                DiskOtpPad::open(&tx_p).is_err(),
                "flock must block concurrent open of same .vcpad"
            );
        }

        let mut p1 = [0u8; DARK_BUCKET_PLAIN_LEN];
        p1[..17].copy_from_slice(b"authentic payload");
        assert_eq!(
            rx.encrypt_bucket_fsync_before_send(&p1),
            Err(OtpError::DirectionMismatch)
        );

        let (seq1, real1) = tx.encrypt_bucket_fsync_before_send(&p1).unwrap();
        assert_eq!(seq1, 0);
        let mut forged = real1;
        forged[0] ^= 0xFF;

        // H6: 20 junk probes with `in_backoff = true` burn 0 bytes AND NEVER lock out valid packet!
        for _ in 0..20 {
            assert_eq!(
                rx.peek_verify_window(&forged, true),
                Err(OtpError::MacForgeryDetected)
            );
            assert_eq!(rx.burned_bytes(), 0);
        }

        // Legitimate packet at current expected slot STILL succeeds IMMEDIATELY even under `in_backoff = true`!
        let (used1, next_seq, next_cur, dec1) = rx.peek_verify_window(&real1, true).unwrap();
        assert_eq!(used1, seq1);
        assert_eq!(dec1, p1);
        rx.commit_rx_up_to(next_seq, next_cur).unwrap();
        assert_eq!(rx.burned_bytes(), DARK_SLOT_STRIDE);

        // N4: Drop 2 consecutive valid frames -> 3rd valid frame auto-resyncs via forward window!
        let _dropped1 = tx
            .encrypt_bucket_fsync_before_send(&[0x11u8; DARK_BUCKET_PLAIN_LEN])
            .unwrap();
        let _dropped2 = tx
            .encrypt_bucket_fsync_before_send(&[0x22u8; DARK_BUCKET_PLAIN_LEN])
            .unwrap();
        let mut p4 = [0u8; DARK_BUCKET_PLAIN_LEN];
        p4[..13].copy_from_slice(b"resynced-slot");
        let (seq4, wire4) = tx.encrypt_bucket_fsync_before_send(&p4).unwrap();

        // While throttled (`in_backoff = true`), forward skip window is throttled...
        assert_eq!(
            rx.peek_verify_window(&wire4, true),
            Err(OtpError::MacForgeryDetected)
        );
        // ...and with `in_backoff = false` (non-throttled IP), forward resync succeeds cleanly!
        let (used4, ns4, nc4, dec4) = rx.peek_verify_window(&wire4, false).unwrap();
        assert_eq!(used4, seq4);
        assert_eq!(dec4, p4);
        rx.commit_rx_up_to(ns4, nc4).unwrap();
        assert_eq!(rx.seq(), 4);
        assert_eq!(rx.burned_bytes(), 4 * DARK_SLOT_STRIDE);

        // Verify skipped slots [1..3] were physically zero-wiped on disk!
        drop(tx);
        drop(rx);
        drop(s2c_tx);
        let mut raw_rx = fs::read(&rx_p).unwrap();
        assert!(
            raw_rx[PAD_HEADER_LEN as usize..(PAD_HEADER_LEN as usize + 4 * DARK_SLOT_STRIDE)]
                .iter()
                .all(|&b| b == 0)
        );
        // Simulate crash between cursor fsync & zero-wipe: plant non-zero byte inside [0..cursor],
        // reopen DiskOtpPad -> open() MUST scrub it back to zeros on disk!
        raw_rx[PAD_HEADER_LEN as usize + 10] = 0xAA;
        fs::write(&rx_p, &raw_rx).unwrap();
        let rx_scrubbed = DiskOtpPad::open(&rx_p).unwrap();
        drop(rx_scrubbed);
        let after_scrub = fs::read(&rx_p).unwrap();
        assert_eq!(after_scrub[PAD_HEADER_LEN as usize + 10], 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn k2_validator_signer_counter_enforces_cap_fails_closed_if_missing_and_survives_restart() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-k2-signer-{stamp}"));
        let mut rng = ShakeRng::from_os();

        let mut signer = ValidatorSigner::generate_in_dir(&dir, 3).unwrap();
        let pk = signer.public_key();
        for i in 0..3u8 {
            let sig = signer.sign_pure(&[i], b"VC-ATT-V5", &mut rng).unwrap();
            assert!(slh_verify_pure(&pk, &[i], b"VC-ATT-V5", &sig));
        }
        assert!(matches!(
            signer.sign_pure(b"4th", b"VC-ATT-V5", &mut rng),
            Err(SignerError::SignatureLimitExceeded { signed: 3, max: 3 })
        ));
        drop(signer);

        // Reload from disk -> counter MUST persist and still refuse 4th signature!
        let mut reloaded = ValidatorSigner::load_from_dir(&dir).unwrap();
        assert_eq!(reloaded.public_key(), pk);
        assert_eq!(reloaded.signed_count(), 3);
        assert!(matches!(
            reloaded.sign_pure(b"after-restart", b"VC-ATT-V5", &mut rng),
            Err(SignerError::SignatureLimitExceeded { signed: 3, max: 3 })
        ));
        drop(reloaded);

        // B-M5: Deleting validator.vccnt while validator.vcsec exists MUST fail closed!
        fs::remove_file(dir.join("validator.vccnt")).unwrap();
        assert!(ValidatorSigner::load_from_dir(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m5_wal_checksum_detects_bitflip_and_safely_truncates_torn_tail() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-m5-wal-{stamp}"));
        let wal_p = dir.join("consensus.vcwal");
        let wal = ConsensusWal::open_or_create(&wal_p).unwrap();

        let cid1 = Hash512([0x11u8; 64]);
        let cid2 = Hash512([0x22u8; 64]);
        wal.append_and_sync(&WalRecord::CommitFinalized(cid1))
            .unwrap();
        wal.append_and_sync(&WalRecord::CommitFinalized(cid2))
            .unwrap();

        // 1. Mid-write power loss during 16B header: append 7 torn trailing bytes!
        {
            let mut f = OpenOptions::new().append(true).open(&wal_p).unwrap();
            f.write_all(&[0x40, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC])
                .unwrap();
            f.sync_all().unwrap();
        }
        let loaded = wal.load_all().unwrap();
        assert_eq!(loaded.len(), 2);

        // 2. Mid-write power loss during body (valid 16B header with valid `hdr_chk` + partial body)!
        {
            let body = encode_wal_record_body(&WalRecord::CommitFinalized(Hash512([0x33u8; 64])));
            let len_u32 = body.len() as u32;
            let hdr_chk = record_header_checksum(b"VC-WAL-HDR-V7", len_u32);
            let chk = record_checksum(b"VC-WAL-CHK-V7", &body);
            let mut f = OpenOptions::new().append(true).open(&wal_p).unwrap();
            f.write_all(&len_u32.to_le_bytes()).unwrap();
            f.write_all(&hdr_chk).unwrap();
            f.write_all(&chk).unwrap();
            f.write_all(&body[..10]).unwrap();
            f.sync_all().unwrap();
        }
        let loaded = wal.load_all().unwrap();
        assert_eq!(loaded.len(), 2);

        // 2b. All-zero unwritten sector tail (32 zero bytes from crash) -> truncates cleanly!
        {
            let mut f = OpenOptions::new().append(true).open(&wal_p).unwrap();
            f.write_all(&[0u8; 32]).unwrap();
            f.sync_all().unwrap();
        }
        let loaded = wal.load_all().unwrap();
        assert_eq!(loaded.len(), 2);

        // 3. M-NEW-3: 1-bit flip in the `len` header (inflating `len` past EOF!) MUST fail fatally,
        //    NEVER silently truncating the record as a torn tail!
        let good_raw = fs::read(&wal_p).unwrap();
        let mut flipped_len = good_raw.clone();
        // Record 1 starts at offset 8; record 2 starts at 8 + 16 + 65 = 89. Flip bit in record 2's len!
        flipped_len[89 + 3] ^= 0x01;
        fs::write(&wal_p, &flipped_len).unwrap();
        let err = wal.load_all().unwrap_err();
        assert!(
            err.to_string().contains("header checksum mismatch"),
            "len bitflip MUST fail fatally, got: {err}"
        );
        // Restore good WAL and flip 1 bit inside body -> body checksum MUST reject fatally!
        let mut flipped_body = good_raw;
        let last = flipped_body.len() - 1;
        flipped_body[last] ^= 0x01;
        fs::write(&wal_p, &flipped_body).unwrap();
        let err = wal.load_all().unwrap_err();
        assert!(
            err.to_string().contains("checksum mismatch"),
            "body bitflip MUST fail fatally, got: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xmss_hot_capsule_and_cache_roundtrip_and_mpc_db_persists() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-xmss-cap-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"xmss-cap-roundtrip");
        let mut c = HashRatchetContinuum::create_with_height("Op", 6, &mut rng);
        let _chunks = c.extract_cold_root_chunks_and_wipe().unwrap();
        let _ = c.reserve_normal_leaf().unwrap();

        let cap = dir.join("operator.vckey");
        save_hot_continuum_capsule(&cap, &c).unwrap();
        assert!(cap.with_extension("xmsscache").exists());

        let loaded = load_hot_continuum_capsule(&cap).unwrap();
        assert_eq!(loaded.continuum_id, c.continuum_id);
        assert_eq!(loaded.next_leaf_idx, 1);
        assert_eq!(loaded.next_rollover_leaf_idx, c.next_rollover_leaf_idx);
        assert_eq!(loaded.cold_prf_hash(), c.cold_prf_hash());
        assert_eq!(loaded.active_root, c.active_root);
        assert_eq!(loaded.tree_cache.len(), c.tree_cache.len());

        // 1-bit corruption in operator.vckey MUST be caught by SHA3-256 checksum!
        let mut bad_cap = fs::read(&cap).unwrap();
        bad_cap[12] ^= 0x01;
        fs::write(&cap, &bad_cap).unwrap();
        match load_hot_continuum_capsule(&cap) {
            Err(e) => assert!(
                e.to_string().contains("checksum mismatch"),
                "expected checksum mismatch, got: {e}"
            ),
            Ok(_) => panic!("corrupted operator.vckey MUST fail checksum verification"),
        }

        // MPC share & wallet notes persistence
        let mpc_path = dir.join("mpc_shares.vcdb");
        let mut shares = HashMap::new();
        shares.insert(
            77,
            Share {
                party_id: 2,
                value: Fp::new(123456789),
            },
        );
        save_mpc_shares_db(&mpc_path, &shares).unwrap();
        let loaded_shares = load_mpc_shares_db(&mpc_path).unwrap();
        assert_eq!(loaded_shares[&77].value, Fp::new(123456789));

        let notes_path = dir.join("wallet_notes.vcdb");
        let notes = vec![(Hash512([0x5Au8; 64]), 1000u64, [0x7Bu8; 32])];
        save_wallet_notes(&notes_path, &notes).unwrap();
        assert_eq!(load_wallet_notes(&notes_path).unwrap(), notes);

        let _ = fs::remove_dir_all(&dir);
    }
}
