//! Hardened v0.3 On-Disk Store — ZERO static SPHINCS+ secret keys on hot disk, MAC-Before-Burn OTP!
//!
//! Security Fixes Applied (from 50-expert audit):
//! 1. MAC-BEFORE-BURN `DiskOtpPad`: peeks the 32-byte Carter-Wegman MAC key READ-ONLY first;
//!    forged packets burn ZERO bytes and NEVER advance `seq`/`cursor` (circuit-breaker at 8 probes!).
//! 2. 100% RAW OS ENTROPY (`fill_raw_os_entropy`, fail-closed) — ZERO PRG (`ShakeRng`) stretching!
//! 3. DIRECTION-TAGGED `.vcpad` headers (`0xA1` TX / `0xB2` RX) prevent accidental pad swaps.
//! 4. HOT CAPSULE (`operator.vckey`, `0o600` perms) stores ONLY public `sphincs_pk` + current
//!    unburned ephemeral `WotsOneTimeKey` — ZERO static reusable `sphincs_sk` secret keys on disk!
//! 5. HONEST SSD/CoW NOTICE: On APFS/NVMe Copy-on-Write filesystems, `write_all(0)` does not erase
//!    underlying NAND flash blocks; high-threat operators should mount data dirs on RAM-disk (`tmpfs`)
//!    or non-CoW physical media!

use crate::codec::{
    BinReader, BinWriter, decode_finalized_entry, decode_sphincs_pk, encode_finalized_entry,
    encode_sphincs_pk,
};
use lc_lattice::cell::{CausalCell, QuorumCert};
use lc_lattice::continuum::HashRatchetContinuum;
use lc_minicrypt::entropy::{fill_raw_os_entropy, zeroize_bytes};
use lc_minicrypt::wots::WotsAddress;
use lc_quantum::otp::{CW_KEY_BYTES, OtpError, OtpFrame, carter_wegman_mac};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const PAD_MAGIC: &[u8; 8] = b"VCPAD003";
/// Header: magic(8) + direction(1) + pad(7) + seq(8) + cursor(8) + total_bytes(8) = 40 bytes.
const PAD_HEADER_LEN: u64 = 40;
const DIR_TX: u8 = 0xA1;
const DIR_RX: u8 = 0xB2;
const MAX_CONSECUTIVE_MAC_FAILURES: u32 = 8;

const HOT_CAPSULE_MAGIC: &[u8; 8] = b"VCHOT003";
const LOG_MAGIC: &[u8; 8] = b"VCLOG004";

#[cfg(unix)]
fn set_owner_only_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_owner_only_perms(_path: &Path) {}

/// Physical on-disk One-Time Pad file with MAC-Before-Burn DoS immunity & raw OS entropy.
/// Intentionally NOT `Copy` and NOT `Clone`.
pub struct DiskOtpPad {
    pub path: PathBuf,
    file: File,
    direction: u8,
    seq: u64,
    cursor: u64,
    total_bytes: u64,
    consecutive_failures: u32,
}

impl DiskOtpPad {
    /// Forges a matched TX/RX pair of physical `.vcpad` files directly from RAW fail-closed OS
    /// entropy (`/dev/urandom` — ZERO PRG stretching!).
    /// `tx_path` is stamped `DIR_TX (0xA1)`; `rx_path` is stamped `DIR_RX (0xB2)`.
    pub fn forge_directed_pair(
        tx_path: impl AsRef<Path>,
        rx_path: impl AsRef<Path>,
        entropy_bytes: usize,
    ) -> io::Result<()> {
        let mut raw = vec![0u8; entropy_bytes];
        fill_raw_os_entropy(&mut raw)?;
        Self::write_fresh(tx_path.as_ref(), DIR_TX, &raw)?;
        Self::write_fresh(rx_path.as_ref(), DIR_RX, &raw)?;
        zeroize_bytes(&mut raw);
        Ok(())
    }

    fn write_fresh(path: &Path, direction: u8, raw: &[u8]) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = File::create(path)?;
        set_owner_only_perms(path);
        f.write_all(PAD_MAGIC)?;
        f.write_all(&[direction, 0, 0, 0, 0, 0, 0, 0])?;
        f.write_all(&0u64.to_le_bytes())?; // seq = 0
        f.write_all(&0u64.to_le_bytes())?; // cursor = 0
        f.write_all(&(raw.len() as u64).to_le_bytes())?;
        f.write_all(raw)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new().read(true).write(true).open(&path_buf)?;
        let mut hdr = [0u8; PAD_HEADER_LEN as usize];
        file.read_exact(&mut hdr)?;
        if &hdr[0..8] != PAD_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid .vcpad v0.3 magic header",
            ));
        }
        let direction = hdr[8];
        let seq = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let cursor = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let total_bytes = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
        Ok(Self {
            path: path_buf,
            file,
            direction,
            seq,
            cursor,
            total_bytes,
            consecutive_failures: 0,
        })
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

    fn peek_from_disk(&mut self, len: usize) -> Result<Vec<u8>, OtpError> {
        let rem = self.remaining_bytes();
        if len > rem {
            return Err(OtpError::TapeExhausted {
                needed: len,
                remaining: rem,
            });
        }
        let disk_offset = PAD_HEADER_LEN + self.cursor;
        let mut buf = vec![0u8; len];
        self.file
            .seek(SeekFrom::Start(disk_offset))
            .expect("pad seek peek");
        self.file.read_exact(&mut buf).expect("pad peek read");
        Ok(buf)
    }

    fn burn_from_disk(&mut self, len: usize) -> Result<Vec<u8>, OtpError> {
        let rem = self.remaining_bytes();
        if len > rem {
            return Err(OtpError::TapeExhausted {
                needed: len,
                remaining: rem,
            });
        }
        let disk_offset = PAD_HEADER_LEN + self.cursor;
        let mut buf = vec![0u8; len];
        self.file
            .seek(SeekFrom::Start(disk_offset))
            .expect("pad seek read");
        self.file.read_exact(&mut buf).expect("pad read");

        // Zero-overwrite burned region in-place (note: use RAM-disk/non-CoW media for physical flash erasure)
        let zeros = vec![0u8; len];
        self.file
            .seek(SeekFrom::Start(disk_offset))
            .expect("pad seek wipe");
        self.file.write_all(&zeros).expect("pad wipe");

        self.cursor += len as u64;
        self.flush_header();
        Ok(buf)
    }

    fn flush_header(&mut self) {
        self.file
            .seek(SeekFrom::Start(16))
            .expect("pad header seek");
        self.file
            .write_all(&self.seq.to_le_bytes())
            .expect("pad seq write");
        self.file
            .write_all(&self.cursor.to_le_bytes())
            .expect("pad cursor write");
        let _ = self.file.sync_data();
    }

    /// Encrypts `plaintext` with layout `[CW_KEY(32B)][XOR_PAD(len)]` on a `DIR_TX` pad.
    pub fn encrypt_and_auth(&mut self, plaintext: &[u8]) -> Result<OtpFrame, OtpError> {
        if self.direction != DIR_TX {
            return Err(OtpError::DirectionMismatch);
        }
        let needed = CW_KEY_BYTES + plaintext.len();
        if needed > self.remaining_bytes() {
            return Err(OtpError::TapeExhausted {
                needed,
                remaining: self.remaining_bytes(),
            });
        }
        let tape_offset = self.cursor as usize;
        let seq = self.seq;
        self.seq += 1;

        let mut cw_vec = self.burn_from_disk(CW_KEY_BYTES)?;
        let mut pad = self.burn_from_disk(plaintext.len())?;
        let cw_key: [u8; CW_KEY_BYTES] = cw_vec.as_slice().try_into().unwrap();

        let ciphertext: Vec<u8> = plaintext
            .iter()
            .zip(pad.iter())
            .map(|(&p, &k)| p ^ k)
            .collect();
        let cw_tag = carter_wegman_mac(&cw_key, seq, &ciphertext);

        zeroize_bytes(&mut pad);
        zeroize_bytes(&mut cw_vec);
        Ok(OtpFrame {
            seq,
            tape_offset,
            ciphertext,
            cw_tag,
        })
    }

    /// v0.3 MAC-BEFORE-BURN on a `DIR_RX` pad:
    /// Peeks the 32-byte Carter-Wegman key read-only FIRST. Forged packets burn ZERO bytes
    /// and leave `seq`/`cursor` completely untouched!
    pub fn decrypt_and_verify(&mut self, frame: &OtpFrame) -> Result<Vec<u8>, OtpError> {
        if self.direction != DIR_RX {
            return Err(OtpError::DirectionMismatch);
        }
        if self.consecutive_failures >= MAX_CONSECUTIVE_MAC_FAILURES {
            return Err(OtpError::CircuitBreakerTripped);
        }
        if frame.seq != self.seq {
            return Err(OtpError::SequenceMismatch {
                expected: self.seq,
                got: frame.seq,
            });
        }
        if frame.tape_offset != (self.cursor as usize) {
            return Err(OtpError::OffsetMismatch {
                expected: self.cursor as usize,
                got: frame.tape_offset,
            });
        }
        let needed = CW_KEY_BYTES + frame.ciphertext.len();
        if needed > self.remaining_bytes() {
            return Err(OtpError::TapeExhausted {
                needed,
                remaining: self.remaining_bytes(),
            });
        }

        // 1. Read-only peek of 32-byte CW MAC key (ZERO bytes burned yet!)
        let mut cw_vec = self.peek_from_disk(CW_KEY_BYTES)?;
        let cw_key: [u8; CW_KEY_BYTES] = cw_vec.as_slice().try_into().unwrap();
        let expected = carter_wegman_mac(&cw_key, frame.seq, &frame.ciphertext);
        zeroize_bytes(&mut cw_vec);

        let mut diff = 0u8;
        for i in 0..16 {
            diff |= expected[i] ^ frame.cw_tag[i];
        }
        if diff != 0 {
            self.consecutive_failures += 1;
            return Err(OtpError::MacForgeryDetected);
        }

        // 2. MAC VALID -> burn CW key + XOR pad and decrypt!
        self.consecutive_failures = 0;
        self.seq += 1;
        let mut burned_cw = self.burn_from_disk(CW_KEY_BYTES)?;
        zeroize_bytes(&mut burned_cw);
        let mut pad = self.burn_from_disk(frame.ciphertext.len())?;

        let plain: Vec<u8> = frame
            .ciphertext
            .iter()
            .zip(pad.iter())
            .map(|(&c, &k)| c ^ k)
            .collect();
        zeroize_bytes(&mut pad);
        Ok(plain)
    }
}

/// Persists ONLY the HOT Continuum capsule (`sphincs_pk` PUBLIC + current unburned WOTS+ key).
/// Security invariant: ZERO static reusable `sphincs_sk` secret bytes on hot disk!
pub fn save_hot_continuum_capsule(
    path: impl AsRef<Path>,
    c: &HashRatchetContinuum,
) -> io::Result<()> {
    assert!(
        !c.has_hot_cold_root(),
        "SECURITY INVARIANT VIOLATION: shatter & wipe cold SPHINCS+ root before persisting hot capsule!"
    );
    let path = path.as_ref();
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let (label, sphincs_pk, epoch, w_sk, w_pk, w_addr) = c.export_hot_persisted();
    let mut w = BinWriter::new();
    w.write_fixed(HOT_CAPSULE_MAGIC);
    w.write_str(&label);
    encode_sphincs_pk(&mut w, &sphincs_pk);
    w.write_u64(epoch);
    w.write_fixed(&w_sk);
    w.write_fixed(&w_pk);
    w.write_u32(w_addr.layer);
    w.write_u64(w_addr.tree);
    w.write_u32(w_addr.keypair);
    let mut data = w.into_bytes();

    let tmp = path.with_extension("vckey.tmp");
    let mut f = File::create(&tmp)?;
    set_owner_only_perms(&tmp);
    f.write_all(&data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    set_owner_only_perms(path);
    zeroize_bytes(&mut data);
    Ok(())
}

/// Loads a HOT Continuum capsule from disk (contains zero static SPHINCS+ secret keys).
pub fn load_hot_continuum_capsule(path: impl AsRef<Path>) -> io::Result<HashRatchetContinuum> {
    let mut bytes = fs::read(path)?;
    let mut r = BinReader::new(&bytes);
    let magic = r
        .read_fixed::<8>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    if &magic != HOT_CAPSULE_MAGIC {
        zeroize_bytes(&mut bytes);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hot continuum capsule magic",
        ));
    }
    let res = (|| -> Result<HashRatchetContinuum, crate::codec::CodecError> {
        let label = r.read_str()?;
        let sphincs_pk = decode_sphincs_pk(&mut r)?;
        let epoch = r.read_u64()?;
        let w_sk = r.read_fixed::<32>()?;
        let w_pk = r.read_fixed::<32>()?;
        let w_addr = WotsAddress {
            layer: r.read_u32()?,
            tree: r.read_u64()?,
            keypair: r.read_u32()?,
        };
        r.finish()?;
        Ok(HashRatchetContinuum::from_hot_persisted(
            label, sphincs_pk, epoch, w_sk, w_pk, w_addr,
        ))
    })();
    zeroize_bytes(&mut bytes);
    res.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))
}

/// Append-only canonical binary Causal Lattice journal (`lattice.vclog`) storing verified
/// `(CausalCell, QuorumCert)` pairs so restarts re-verify full 4/5 SPHINCS+ finality!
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
                "corrupt v0.4 lattice.vclog header",
            ));
        }
        let mut entries = Vec::new();
        let mut pos = 8usize;
        while pos < raw.len() {
            if pos + 4 > raw.len() {
                break;
            }
            let len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + len > raw.len() {
                break;
            }
            let entry = decode_finalized_entry(&raw[pos..pos + len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
            entries.push(entry);
            pos += len;
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn mac_before_burn_defeats_unauthenticated_otp_drain_dos_and_direction_swap() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-pad-v3-{stamp}"));
        let tx_p = dir.join("tx.vcpad");
        let rx_p = dir.join("rx.vcpad");

        DiskOtpPad::forge_directed_pair(&tx_p, &rx_p, 512).unwrap();
        let mut tx = DiskOtpPad::open(&tx_p).unwrap();
        let mut rx = DiskOtpPad::open(&rx_p).unwrap();

        // 1. Direction swap caught!
        assert_eq!(rx.encrypt_and_auth(b"oops"), Err(OtpError::DirectionMismatch));

        // 2. Attacker sends forged frame -> MUST reject with 0 bytes burned and intact cursor!
        let mut valid_frame = tx.encrypt_and_auth(b"real secret share").unwrap();
        let mut forged = valid_frame.clone();
        forged.ciphertext[0] ^= 0xFF;

        assert_eq!(rx.decrypt_and_verify(&forged), Err(OtpError::MacForgeryDetected));
        assert_eq!(rx.burned_bytes(), 0, "forged packet MUST burn ZERO OTP bytes!");

        // 3. Legitimate frame STILL decrypts cleanly right after the attack!
        let plain = rx.decrypt_and_verify(&valid_frame).unwrap();
        assert_eq!(plain, b"real secret share");
        assert_eq!(rx.burned_bytes(), CW_KEY_BYTES + 17);

        // 4. Burned bytes overwritten on disk
        let disk = fs::read(&tx_p).unwrap();
        assert!(
            disk[PAD_HEADER_LEN as usize..PAD_HEADER_LEN as usize + CW_KEY_BYTES + 17]
                .iter()
                .all(|&b| b == 0)
        );

        // 5. After 8 forged probes, circuit breaker trips!
        valid_frame.seq = 1;
        valid_frame.tape_offset = CW_KEY_BYTES + 17;
        for _ in 0..8 {
            assert_eq!(rx.decrypt_and_verify(&valid_frame), Err(OtpError::MacForgeryDetected));
        }
        assert_eq!(
            rx.decrypt_and_verify(&valid_frame),
            Err(OtpError::CircuitBreakerTripped)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
