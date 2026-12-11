//! On-Disk Store v0.5 — Hot XMSS Account Capsules, Tree Cache, Pending Cell Outbox,
//! Persistent Validator Signer Counter, Durable MPC Share Store, Finalized Log, and OTP Pads.
//!
//! Honest storage notes:
//! - Hot capsule (`operator.vckey`, `0o600` perms) stores public cold root + current unburned
//!   hot XMSS seed and monotonic `next_leaf_idx` (reserved & fsynced BEFORE signing).
//! - On APFS/NVMe Copy-on-Write filesystems, `write_all(0)` does not erase underlying NAND flash
//!   blocks; mount hot pads on volatile `tmpfs` / RAM-disk for physical erasure.

use crate::codec::{
    BinReader, BinWriter, DARK_BUCKET_PLAIN_LEN, DARK_BUCKET_WIRE_LEN, decode_attestation_from,
    decode_cell, decode_cell_from, decode_finalized_entry, decode_slh_pk, decode_xmss_root,
    encode_attestation_into, encode_cell, encode_cell_into, encode_finalized_entry, encode_slh_pk,
    encode_xmss_root,
};
use lc_lattice::cell::{CausalCell, QuorumCert, SectorAttestation};
use lc_lattice::continuum::HashRatchetContinuum;
use lc_minicrypt::entropy::{ShakeRng, fill_raw_os_entropy, zeroize_bytes};
use lc_minicrypt::field::{Fp, GOLDILOCKS_MODULUS};
use lc_minicrypt::keccak::Hash512;
use lc_minicrypt::slh_dsa::{N, SLH_SK_BYTES, SlhPublicKey, SlhSecretKey, SlhSignature};
use lc_quantum::otp::OtpError;
use lc_quantum::poly1305::{ct_eq_16, poly1305_clamped_r_is_zero, poly1305_mac};
use lc_spacetime::mpc::Share;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const PAD_MAGIC: &[u8; 8] = b"VCPAD005";
const PAD_HEADER_LEN: u64 = 40;
const DIR_TX: u8 = 0xA1;
const DIR_RX: u8 = 0xB2;
/// Each Dark Plane slot consumes 32B Poly1305 key + 240B XOR pad = 272 bytes.
pub const DARK_SLOT_KEY_BYTES: usize = 32;
pub const DARK_SLOT_STRIDE: usize = DARK_SLOT_KEY_BYTES + DARK_BUCKET_PLAIN_LEN; // 272 bytes
/// Forward resynchronization window on dropped frames (`N4` / `P3`).
pub const MAX_SKIP_WINDOW: usize = 32;

const HOT_CAPSULE_MAGIC: &[u8; 8] = b"VCHOT005";
const XMSS_CACHE_MAGIC: &[u8; 8] = b"VXCAC005";
const LOG_MAGIC: &[u8; 8] = b"VCLOG005";
const WAL_MAGIC: &[u8; 8] = b"VCWAL005";
const VALIDATOR_CNT_MAGIC: &[u8; 8] = b"VCCNT005";
const MPC_DB_MAGIC: &[u8; 8] = b"VCMPC005";

/// Diagnostic signature counter cap (SLH-DSA-SHAKE-128f supports up to 2^64 signatures).
pub const DEFAULT_VALIDATOR_MAX_SIGNATURES: u64 = 1u64 << 40;

#[cfg(unix)]
pub fn set_owner_only_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn set_owner_only_perms(_path: &Path) {}

/// Writes `data` atomically (`tmp -> fsync -> rename`) with optional `0o600` permissions.
pub fn write_file_atomic(path: &Path, data: &[u8], owner_only: bool) -> io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp.atomic");
    let mut f = File::create(&tmp)?;
    if owner_only {
        set_owner_only_perms(&tmp);
    }
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    if owner_only {
        set_owner_only_perms(path);
    }
    Ok(())
}

// =================================================================================================
// Persistent FIPS 205 Validator Signer with Monotonic Fsync Signature Counter (K2)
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
        signer.persist_counter()?;
        Ok(signer)
    }

    /// Loads an existing `validator.vcsec` and its persistent `validator.vccnt` from `dir`.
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
        let arr: [u8; SLH_SK_BYTES] = raw.as_slice().try_into().unwrap();
        let sk = SlhSecretKey::from_bytes(&arr);
        zeroize_bytes(&mut raw);
        set_owner_only_perms(&sk_path);

        let counter_path = dir.join("validator.vccnt");
        let (signed_count, max_signatures) = if counter_path.exists() {
            let c_raw = fs::read(&counter_path)?;
            if c_raw.len() != 24 || &c_raw[0..8] != VALIDATOR_CNT_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt validator.vccnt",
                ));
            }
            let cnt = u64::from_le_bytes(c_raw[8..16].try_into().unwrap());
            let max = u64::from_le_bytes(c_raw[16..24].try_into().unwrap());
            (cnt, max)
        } else {
            (0, DEFAULT_VALIDATOR_MAX_SIGNATURES)
        };

        let signer = Self {
            sk,
            counter_path,
            signed_count,
            max_signatures,
        };
        if !signer.counter_path.exists() {
            signer.persist_counter()?;
        }
        Ok(signer)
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

    fn persist_counter(&self) -> io::Result<()> {
        let mut buf = [0u8; 24];
        buf[0..8].copy_from_slice(VALIDATOR_CNT_MAGIC);
        buf[8..16].copy_from_slice(&self.signed_count.to_le_bytes());
        buf[16..24].copy_from_slice(&self.max_signatures.to_le_bytes());
        write_file_atomic(&self.counter_path, &buf, true)
    }

    /// Atomically increments & fsyncs the signature counter BEFORE producing the FIPS 205 signature.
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
        self.signed_count += 1;
        self.persist_counter()?;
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
        if raw.len() != 12 + count * 18 {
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
// DiskOtpPad v0.5 — Headerless 256B RFC 8439 Poly1305 + Forward Resync Window + Backoff (N3/N4/P3)
// =================================================================================================

fn dark_poly1305_tag(poly_key: &[u8; 32], seq: u64, ciphertext: &[u8; DARK_BUCKET_PLAIN_LEN]) -> [u8; 16] {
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
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
}

impl DiskOtpPad {
    pub fn forge_directed_pair(
        tx_path: impl AsRef<Path>,
        rx_path: impl AsRef<Path>,
        key_bytes: usize,
    ) -> io::Result<()> {
        assert!(
            key_bytes >= DARK_SLOT_STRIDE,
            "OTP pad must hold at least 1 slot ({DARK_SLOT_STRIDE} bytes)"
        );
        let mut entropy = vec![0u8; key_bytes];
        fill_raw_os_entropy(&mut entropy)?;

        let res_tx = Self::write_new_pad(tx_path.as_ref(), DIR_TX, &entropy);
        let res_rx = Self::write_new_pad(rx_path.as_ref(), DIR_RX, &entropy);
        zeroize_bytes(&mut entropy);
        res_tx?;
        res_rx?;
        Ok(())
    }

    fn write_new_pad(path: &Path, direction: u8, key_material: &[u8]) -> io::Result<()> {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        let mut f = File::create(path)?;
        set_owner_only_perms(path);
        f.write_all(PAD_MAGIC)?;
        f.write_all(&[direction, 0, 0, 0, 0, 0, 0, 0])?;
        f.write_all(&0u64.to_le_bytes())?;
        f.write_all(&0u64.to_le_bytes())?;
        f.write_all(&(key_material.len() as u64).to_le_bytes())?;
        f.write_all(key_material)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        let mut hdr = [0u8; PAD_HEADER_LEN as usize];
        file.read_exact(&mut hdr)?;
        if &hdr[0..8] != PAD_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid v0.5 .vcpad magic",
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
        Ok(Self {
            path,
            file,
            direction,
            seq,
            cursor,
            total_bytes,
            consecutive_failures: 0,
            backoff_until: None,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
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
            .expect("pad seek peek");
        self.file.read_exact(buf).expect("pad read peek");
        Ok(())
    }

    fn zero_wipe_range(&mut self, start_cursor: u64, end_cursor: u64) {
        if end_cursor <= start_cursor {
            return;
        }
        let len = (end_cursor - start_cursor) as usize;
        let zeros = vec![0u8; len];
        self.file
            .seek(SeekFrom::Start(PAD_HEADER_LEN + start_cursor))
            .expect("pad seek wipe");
        self.file.write_all(&zeros).expect("pad write zeros");
    }

    fn flush_header_fsync(&mut self) {
        self.file
            .seek(SeekFrom::Start(16))
            .expect("pad header seek");
        self.file
            .write_all(&self.seq.to_le_bytes())
            .expect("pad seq write");
        self.file
            .write_all(&self.cursor.to_le_bytes())
            .expect("pad cursor write");
        let _ = self.file.sync_all();
    }

    /// Sender path (`P3` / `R5`):
    /// Encrypts a fixed 240-byte bucket into a headerless 256-byte wire frame (`[240B ct || 16B tag]`),
    /// skipping any `clamped_r == 0` slot, wiping the burned slot, and calling `fsync` STRICTLY
    /// BEFORE returning the wire bytes. Retries re-send the exact returned `[u8; 256]`!
    pub fn encrypt_bucket_fsync_before_send(
        &mut self,
        plaintext: &[u8; DARK_BUCKET_PLAIN_LEN],
    ) -> Result<[u8; DARK_BUCKET_WIRE_LEN], OtpError> {
        if self.direction != DIR_TX {
            return Err(OtpError::DirectionMismatch);
        }

        let start_cursor = self.cursor;
        let mut slot = [0u8; DARK_SLOT_STRIDE];
        let used_seq;
        loop {
            self.peek_at(self.cursor, &mut slot)?;
            let mut key = [0u8; DARK_SLOT_KEY_BYTES];
            key.copy_from_slice(&slot[..DARK_SLOT_KEY_BYTES]);
            let cur_seq = self.seq;
            self.seq += 1;
            self.cursor += DARK_SLOT_STRIDE as u64;
            if poly1305_clamped_r_is_zero(&key) {
                zeroize_bytes(&mut key);
                continue; // deterministic r==0 skip on both sides
            }
            used_seq = cur_seq;
            break;
        }

        let mut poly_key = [0u8; DARK_SLOT_KEY_BYTES];
        poly_key.copy_from_slice(&slot[..DARK_SLOT_KEY_BYTES]);
        let mut ct = [0u8; DARK_BUCKET_PLAIN_LEN];
        for i in 0..DARK_BUCKET_PLAIN_LEN {
            ct[i] = plaintext[i] ^ slot[DARK_SLOT_KEY_BYTES + i];
        }
        let tag = dark_poly1305_tag(&poly_key, used_seq, &ct);

        zeroize_bytes(&mut slot);
        zeroize_bytes(&mut poly_key);

        // Zero-wipe consumed slot(s) and fsync header BEFORE returning bytes to transmit!
        self.zero_wipe_range(start_cursor, self.cursor);
        self.flush_header_fsync();

        let mut wire = [0u8; DARK_BUCKET_WIRE_LEN];
        wire[..DARK_BUCKET_PLAIN_LEN].copy_from_slice(&ct);
        wire[DARK_BUCKET_PLAIN_LEN..].copy_from_slice(&tag);
        Ok(wire)
    }

    /// Receiver step 1 (`N3` / `N4` / `P3`):
    /// Read-only peeks `0..=MAX_SKIP_WINDOW` slots, verifying RFC 8439 Poly1305 BEFORE burning
    /// any bytes! Does NOT advance `seq`/`cursor` yet — caller executes handler first, then
    /// calls `commit_rx_up_to(next_seq, next_cursor)`!
    /// Uses exponential backoff (capped at 30s) instead of a permanent circuit breaker.
    pub fn peek_verify_window(
        &mut self,
        wire: &[u8; DARK_BUCKET_WIRE_LEN],
        enforce_backoff: bool,
    ) -> Result<(u64, u64, [u8; DARK_BUCKET_PLAIN_LEN]), OtpError> {
        if self.direction != DIR_RX {
            return Err(OtpError::DirectionMismatch);
        }
        if enforce_backoff {
            if let Some(until) = self.backoff_until {
                if Instant::now() < until {
                    return Err(OtpError::MacForgeryDetected);
                }
            }
        }

        let mut ct = [0u8; DARK_BUCKET_PLAIN_LEN];
        ct.copy_from_slice(&wire[..DARK_BUCKET_PLAIN_LEN]);
        let mut wire_tag = [0u8; 16];
        wire_tag.copy_from_slice(&wire[DARK_BUCKET_PLAIN_LEN..]);

        let mut cand_seq = self.seq;
        let mut cand_cursor = self.cursor;
        let mut valid_slots_checked = 0usize;
        let mut slot = [0u8; DARK_SLOT_STRIDE];

        while valid_slots_checked <= MAX_SKIP_WINDOW {
            if cand_cursor + (DARK_SLOT_STRIDE as u64) > self.total_bytes {
                break;
            }
            self.peek_at(cand_cursor, &mut slot)?;
            let mut poly_key = [0u8; DARK_SLOT_KEY_BYTES];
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
                self.backoff_until = None;
                return Ok((cand_seq + 1, next_cursor, plain));
            }

            valid_slots_checked += 1;
            cand_seq += 1;
            cand_cursor = next_cursor;
        }

        zeroize_bytes(&mut slot);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= 4 {
            let exp = (self.consecutive_failures - 4).min(8);
            let delay_ms = (100u64 << exp).min(30_000);
            self.backoff_until = Some(Instant::now() + Duration::from_millis(delay_ms));
        }
        Err(OtpError::MacForgeryDetected)
    }

    /// Receiver step 2 (`P3` / `Q1`):
    /// Called AFTER request handling succeeds — commits new `seq`/`cursor` with `fsync` and
    /// zero-wipes all consumed & skipped slots `[old_cursor .. next_cursor]`!
    pub fn commit_rx_up_to(&mut self, next_seq: u64, next_cursor: u64) {
        let old_cursor = self.cursor;
        self.seq = next_seq;
        self.cursor = next_cursor;
        self.zero_wipe_range(old_cursor, next_cursor);
        self.flush_header_fsync();
    }
}

// =================================================================================================
// Hot XMSS Account Capsule (`operator.vckey`) + Public Tree Cache (`operator.xmsscache`)
// + Pending Cell Outbox (`pending_cell.vcbin`)
// =================================================================================================

fn xmss_cache_path(capsule_path: &Path) -> PathBuf {
    capsule_path.with_extension("xmsscache")
}

/// Persists ONLY the HOT XMSS Account Capsule (`0o600`, atomic `tmp -> fsync -> rename`)
/// AND caches the public XMSS tree nodes in `<capsule>.xmsscache`!
pub fn save_hot_continuum_capsule(
    path: impl AsRef<Path>,
    c: &HashRatchetContinuum,
) -> io::Result<()> {
    assert!(
        !c.has_hot_cold_root(),
        "SECURITY INVARIANT VIOLATION: shatter & wipe cold SLH-DSA root before persisting hot capsule!"
    );
    let path = path.as_ref();
    let (label, cold_pk, epoch, tree_epoch, active_root, active_sk_seed, next_leaf_idx) =
        c.export_hot_persisted();

    let mut w = BinWriter::new();
    w.write_fixed(HOT_CAPSULE_MAGIC);
    w.write_str(&label);
    encode_slh_pk(&mut w, &cold_pk);
    w.write_u64(epoch);
    w.write_u64(tree_epoch);
    encode_xmss_root(&mut w, &active_root);
    w.write_fixed(&active_sk_seed);
    w.write_u32(next_leaf_idx);
    let mut data = w.into_bytes();
    let res = write_file_atomic(path, &data, true);
    zeroize_bytes(&mut data);
    res?;

    // Cache public XMSS tree nodes if not already matching root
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

/// Loads a HOT XMSS Account Capsule (and its public `.xmsscache` if valid).
pub fn load_hot_continuum_capsule(path: impl AsRef<Path>) -> io::Result<HashRatchetContinuum> {
    let path = path.as_ref();
    let mut bytes = fs::read(path)?;
    let mut r = BinReader::new(&bytes);
    let magic = r
        .read_fixed::<8>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    if &magic != HOT_CAPSULE_MAGIC {
        zeroize_bytes(&mut bytes);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid v0.5 hot continuum capsule magic",
        ));
    }

    let parsed = (|| -> Result<_, crate::codec::CodecError> {
        let label = r.read_str()?;
        let cold_pk = decode_slh_pk(&mut r)?;
        let epoch = r.read_u64()?;
        let tree_epoch = r.read_u64()?;
        let active_root = decode_xmss_root(&mut r)?;
        let active_sk_seed = r.read_fixed::<N>()?;
        let next_leaf_idx = r.read_u32()?;
        r.finish()?;
        Ok((
            label,
            cold_pk,
            epoch,
            tree_epoch,
            active_root,
            active_sk_seed,
            next_leaf_idx,
        ))
    })();
    zeroize_bytes(&mut bytes);
    let (label, cold_pk, epoch, tree_epoch, active_root, active_sk_seed, next_leaf_idx) =
        parsed.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;

    // Try loading cached public XMSS nodes so boot is instant
    let cached = load_xmss_cache(&xmss_cache_path(path), &active_root.root);

    Ok(HashRatchetContinuum::from_hot_persisted(
        label,
        cold_pk,
        epoch,
        tree_epoch,
        active_root,
        active_sk_seed,
        next_leaf_idx,
        cached,
    ))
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
    if raw.len() != 28 + cnt * N {
        return None;
    }
    let mut nodes = Vec::with_capacity(cnt);
    for i in 0..cnt {
        let off = 28 + i * N;
        nodes.push(raw[off..off + N].try_into().unwrap());
    }
    Some(nodes)
}

/// Saves a signed pending cell atomically (`fsync`) BEFORE sending over TCP (exact-byte retries!).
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
    }
    Ok(())
}

// =================================================================================================
// Append-Only Finalized Lattice Journal (`lattice.vclog`)
// =================================================================================================

pub struct LatticeLog {
    path: PathBuf,
}

impl LatticeLog {
    pub fn open_or_create(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        if !path.exists() {
            let mut f = File::create(&path)?;
            f.write_all(LOG_MAGIC)?;
            f.sync_all()?;
        }
        Ok(Self { path })
    }

    pub fn append_finalized(&self, cell: &CausalCell, cert: &QuorumCert) -> io::Result<()> {
        let encoded = encode_finalized_entry(cell, cert);
        let mut f = OpenOptions::new().append(true).open(&self.path)?;
        f.write_all(&(encoded.len() as u32).to_le_bytes())?;
        f.write_all(&encoded)?;
        f.sync_data()?;
        Ok(())
    }

    pub fn load_all(&self) -> io::Result<Vec<(CausalCell, QuorumCert)>> {
        let raw = fs::read(&self.path)?;
        if raw.len() < 8 || &raw[0..8] != LOG_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt v0.5 lattice.vclog header",
            ));
        }
        let mut entries = Vec::new();
        let mut pos = 8usize;
        while pos < raw.len() {
            if pos + 4 > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated length prefix in lattice.vclog",
                ));
            }
            let len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + len > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated record body in lattice.vclog",
                ));
            }
            let entry = decode_finalized_entry(&raw[pos..pos + len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
            entries.push(entry);
            pos += len;
        }
        Ok(entries)
    }
}

// =================================================================================================
// Consensus Write-Ahead Log (`consensus.vcwal`, fsync STRICTLY BEFORE emitting attestations — K3)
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

pub struct ConsensusWal {
    path: PathBuf,
}

impl ConsensusWal {
    pub fn open_or_create(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        if !path.exists() {
            let mut f = File::create(&path)?;
            f.write_all(WAL_MAGIC)?;
            f.sync_all()?;
        }
        Ok(Self { path })
    }

    /// Appends a WAL record and calls `sync_all()` BEFORE returning!
    /// MUST be called before transmitting any `BatchInclusionProof` across the network.
    pub fn append_and_sync(&self, rec: &WalRecord) -> io::Result<()> {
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
        let body = w.into_bytes();
        let mut f = OpenOptions::new().append(true).open(&self.path)?;
        f.write_all(&(body.len() as u32).to_le_bytes())?;
        f.write_all(&body)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn load_all(&self) -> io::Result<Vec<WalRecord>> {
        let raw = fs::read(&self.path)?;
        if raw.len() < 8 || &raw[0..8] != WAL_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt v0.5 consensus.vcwal header",
            ));
        }
        let mut out = Vec::new();
        let mut pos = 8usize;
        while pos < raw.len() {
            if pos + 4 > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated length prefix in consensus.vcwal",
                ));
            }
            let len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + len > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated record body in consensus.vcwal",
                ));
            }
            let mut r = BinReader::new(&raw[pos..pos + len]);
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
    fn n3_n4_p3_headerless_poly1305_junk_probes_and_dropped_frame_resync() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-store-v5-test-{stamp}"));
        let tx_p = dir.join("tx.vcpad");
        let rx_p = dir.join("rx.vcpad");

        DiskOtpPad::forge_directed_pair(&tx_p, &rx_p, 8192).unwrap();
        let mut tx = DiskOtpPad::open(&tx_p).unwrap();
        let mut rx = DiskOtpPad::open(&rx_p).unwrap();

        let mut p1 = [0u8; DARK_BUCKET_PLAIN_LEN];
        p1[..17].copy_from_slice(b"authentic payload");
        assert_eq!(
            rx.encrypt_bucket_fsync_before_send(&p1),
            Err(OtpError::DirectionMismatch)
        );

        let real1 = tx.encrypt_bucket_fsync_before_send(&p1).unwrap();
        let mut forged = real1;
        forged[0] ^= 0xFF;

        // 10 junk probes: 0 bytes burned AND NO permanent lockout (N3)!
        for _ in 0..10 {
            assert_eq!(
                rx.peek_verify_window(&forged, false),
                Err(OtpError::MacForgeryDetected)
            );
            assert_eq!(rx.burned_bytes(), 0);
        }

        // Legitimate frame still succeeds immediately once backoff window clears!
        let (next_seq, next_cur, dec1) = rx.peek_verify_window(&real1, false).unwrap();
        assert_eq!(dec1, p1);
        rx.commit_rx_up_to(next_seq, next_cur);
        assert_eq!(rx.burned_bytes(), DARK_SLOT_STRIDE);

        // N4: Drop 2 consecutive valid frames -> 3rd valid frame auto-resyncs via forward window!
        let _dropped1 = tx.encrypt_bucket_fsync_before_send(&[0x11u8; DARK_BUCKET_PLAIN_LEN]).unwrap();
        let _dropped2 = tx.encrypt_bucket_fsync_before_send(&[0x22u8; DARK_BUCKET_PLAIN_LEN]).unwrap();
        let mut p4 = [0u8; DARK_BUCKET_PLAIN_LEN];
        p4[..13].copy_from_slice(b"resynced-slot");
        let wire4 = tx.encrypt_bucket_fsync_before_send(&p4).unwrap();

        let (ns4, nc4, dec4) = rx.peek_verify_window(&wire4, false).unwrap();
        assert_eq!(dec4, p4);
        rx.commit_rx_up_to(ns4, nc4);
        assert_eq!(rx.seq(), 4);
        assert_eq!(rx.burned_bytes(), 4 * DARK_SLOT_STRIDE);

        // Verify skipped slots [1..3] were physically zero-wiped on disk!
        let raw_rx = fs::read(&rx_p).unwrap();
        assert!(raw_rx[PAD_HEADER_LEN as usize..(PAD_HEADER_LEN as usize + 4 * DARK_SLOT_STRIDE)]
            .iter()
            .all(|&b| b == 0));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn k2_validator_signer_counter_enforces_cap_and_survives_restart() {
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
        assert_eq!(loaded.active_root, c.active_root);
        assert_eq!(loaded.tree_cache.len(), c.tree_cache.len());

        // MPC share persistence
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

        let _ = fs::remove_dir_all(&dir);
    }
}
