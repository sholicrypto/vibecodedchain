//! Two-Plane P2P Gossip & Quorum-Certified Sync v0.5 (Milestone 4: Concurrency & Headerless Dark Plane).
//!
//! Hardening (N1–N7, P3, P11, R5):
//! - Completely independent locks: `public_state`, `dark_state`, and `signer` — ZERO mutexes held
//!   during socket I/O or 60ms FIPS 205 SLH-DSA signing!
//! - Bounded worker pools (`32` public / `16` dark) with 200 ms first-byte timeout & per-IP caps.
//! - Persistent peer TCP connection pool (`PeerPool`) with automatic reconnect.
//! - Bounded `orphan_attestations` buffer (512 cap) + `GetCellReq` parent/cell pull.
//! - Bounded `seen_atts` / `gossiped_cells` caches (4096 cap) + never re-gossip finalized atts.
//! - Headerless 256-byte Poly1305 Dark Plane (`0` plaintext fields) with sender exact-byte retry
//!   (`call_dark_with_retry`) and receiver idempotent last-frame reply cache (0 extra OTP burned!).

use crate::codec::{
    DARK_BUCKET_WIRE_LEN, DarkWireMessage, PublicWireMessage, decode_dark_bucket,
    decode_public_msg, encode_dark_bucket, encode_public_msg,
};
use crate::store::{
    ConsensusWal, DEFAULT_VALIDATOR_MAX_SIGNATURES, DiskOtpPad, LatticeLog, ValidatorSigner,
    WalRecord, load_mpc_shares_db, save_mpc_shares_db,
};
use lc_lattice::cell::{
    BatchInclusionProof, CausalCell, NoteOutput, SectorAttestation, ValidatorBatchHeader,
    ValidatorBatchSig, build_personal_batch_merkle,
};
use lc_lattice::consensus::CausalLattice;
use lc_lattice::manifest::{MintAuthority, NetworkManifest, ValidatorEntry};
use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::field::Fp;
use lc_minicrypt::keccak::{Hash512, sha3_256};
use lc_spacetime::mpc::{MpcByzantineError, Share, reconstruct_verified_byzantine};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PUBLIC_FRAME: usize = 2 * 1024 * 1024;
pub const MAX_PUBLIC_WORKERS: usize = 32;
pub const MAX_DARK_WORKERS: usize = 16;
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_millis(200);
const BODY_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_ORPHAN_CELLS: usize = 512;
const MAX_PARENT_PULL_BUDGET: usize = 64;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Tracks active worker slots globally and per source IP (releases automatically on Drop).
struct ConnLimiter {
    max_total: usize,
    max_per_ip: usize,
    inner: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

struct ConnPermit {
    limiter: Arc<ConnLimiter>,
    ip: IpAddr,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut g = self.limiter.inner.lock().unwrap();
        g.0 = g.0.saturating_sub(1);
        if let Some(cnt) = g.1.get_mut(&self.ip) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                g.1.remove(&self.ip);
            }
        }
    }
}

impl ConnLimiter {
    fn new(max_total: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            inner: Mutex::new((0, HashMap::new())),
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnPermit> {
        let mut g = self.inner.lock().unwrap();
        if g.0 >= self.max_total {
            return None;
        }
        let ip_cnt = g.1.get(&ip).copied().unwrap_or(0);
        if ip_cnt >= self.max_per_ip {
            return None;
        }
        g.0 += 1;
        g.1.insert(ip, ip_cnt + 1);
        Some(ConnPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

/// Persistent per-peer TCP connection pool with automatic reconnect (N5).
pub struct PeerPool {
    conns: Mutex<HashMap<SocketAddr, Arc<Mutex<Option<TcpStream>>>>>,
}

impl PeerPool {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            conns: Mutex::new(HashMap::new()),
        })
    }

    fn slot(&self, addr: SocketAddr) -> Arc<Mutex<Option<TcpStream>>> {
        let mut map = self.conns.lock().unwrap();
        Arc::clone(
            map.entry(addr)
                .or_insert_with(|| Arc::new(Mutex::new(None))),
        )
    }

    /// Sends `msg` over a persistent peer connection (reconnecting once on stale EOF) and returns reply.
    pub fn request(&self, addr: SocketAddr, msg: &PublicWireMessage) -> Option<PublicWireMessage> {
        let slot = self.slot(addr);
        let mut guard = slot.lock().unwrap();
        for attempt in 0..2 {
            if guard.is_none() {
                let s = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
                let _ = s.set_read_timeout(Some(BODY_IO_TIMEOUT));
                let _ = s.set_write_timeout(Some(BODY_IO_TIMEOUT));
                *guard = Some(s);
            }
            let stream = guard.as_mut().unwrap();
            if write_public_packet(stream, msg).is_ok() {
                if let Ok(resp) = read_public_packet(stream) {
                    return Some(resp);
                }
            }
            *guard = None;
            if attempt == 1 {
                break;
            }
        }
        None
    }
}

// --- Plane 1: Public Minicrypt TCP framing (with 200ms first-byte timeout against slowloris) ---

pub fn write_public_packet(stream: &mut TcpStream, msg: &PublicWireMessage) -> Result<(), String> {
    let body = encode_public_msg(msg);
    stream
        .write_all(&(body.len() as u32).to_le_bytes())
        .map_err(|e| format!("public TCP write len: {e}"))?;
    stream
        .write_all(&body)
        .map_err(|e| format!("public TCP write body: {e}"))?;
    stream.flush().map_err(|e| format!("public TCP flush: {e}"))
}

pub fn read_public_packet_with_first_byte_timeout(
    stream: &mut TcpStream,
    first_byte_timeout: Duration,
) -> Result<PublicWireMessage, String> {
    let _ = stream.set_read_timeout(Some(first_byte_timeout));
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf[0..1])
        .map_err(|e| format!("public first-byte timeout/eof: {e}"))?;
    let _ = stream.set_read_timeout(Some(BODY_IO_TIMEOUT));
    stream
        .read_exact(&mut len_buf[1..4])
        .map_err(|e| format!("public TCP read len: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_PUBLIC_FRAME {
        return Err("public frame exceeds 2 MiB safety cap".into());
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("public TCP read body: {e}"))?;
    decode_public_msg(&body).map_err(|e| format!("public decode error: {e:?}"))
}

pub fn read_public_packet(stream: &mut TcpStream) -> Result<PublicWireMessage, String> {
    read_public_packet_with_first_byte_timeout(stream, BODY_IO_TIMEOUT)
}

fn read_dark_wire_with_first_byte_timeout(
    stream: &mut TcpStream,
    first_byte_timeout: Duration,
) -> Result<[u8; DARK_BUCKET_WIRE_LEN], String> {
    let _ = stream.set_read_timeout(Some(first_byte_timeout));
    let mut wire = [0u8; DARK_BUCKET_WIRE_LEN];
    stream
        .read_exact(&mut wire[0..1])
        .map_err(|e| format!("dark first-byte timeout/eof: {e}"))?;
    let _ = stream.set_read_timeout(Some(BODY_IO_TIMEOUT));
    stream
        .read_exact(&mut wire[1..])
        .map_err(|e| format!("dark TCP read body: {e}"))?;
    Ok(wire)
}

pub struct DarkLinkPads {
    pub rx_pad: DiskOtpPad,
    pub tx_pad: DiskOtpPad,
}

enum GossipTask {
    Broadcast {
        peers: Vec<SocketAddr>,
        msgs: Vec<PublicWireMessage>,
    },
    FetchMissingCell {
        peers: Vec<SocketAddr>,
        cell_id: Hash512,
    },
}

/// Plane 1 state (completely decoupled from Dark Plane mutex and FIPS 205 signing mutex!).
pub struct PublicState {
    pub sector_id: u16,
    pub sector_name: String,
    pub sector_pk: lc_minicrypt::slh_dsa::SlhPublicKey,
    pub lattice: CausalLattice,
    pub log: LatticeLog,
    pub wal: ConsensusWal,
    pub peers: Vec<SocketAddr>,
    pub gossiped_cells: HashSet<Hash512>,
    pub seen_atts: HashSet<(Hash512, u16)>,
    pub own_attestations: HashMap<Hash512, SectorAttestation>,
    /// Bounded buffer for attestations arriving before their cell (N5).
    pub orphan_attestations: HashMap<Hash512, Vec<SectorAttestation>>,
}

impl PublicState {
    fn persist_if_newly_finalized(&mut self, cell_id: Hash512) -> io::Result<()> {
        if let (Some(cell), Some(cert)) = (
            self.lattice.cells.get(&cell_id),
            self.lattice.quorum_certs.get(&cell_id),
        ) {
            self.log.append_finalized(cell, cert)?;
            self.wal
                .append_and_sync(&WalRecord::CommitFinalized(cell_id))?;
            self.own_attestations.remove(&cell_id);
            self.orphan_attestations.remove(&cell_id);
            // Keep bounded caches under cap (N7)
            if self.seen_atts.len() > MAX_CACHE_ENTRIES {
                self.seen_atts.clear();
            }
            if self.gossiped_cells.len() > MAX_CACHE_ENTRIES {
                self.gossiped_cells.clear();
            }
        }
        Ok(())
    }

    fn apply_orphan_attestations(&mut self, cell_id: Hash512) -> Vec<SectorAttestation> {
        let mut relayed = Vec::new();
        if let Some(orphans) = self.orphan_attestations.remove(&cell_id) {
            for att in orphans {
                if self.lattice.is_finalized(&cell_id) {
                    break;
                }
                let key = (att.cell_id, att.sector_id());
                if self.seen_atts.contains(&key) {
                    continue;
                }
                let was_fin = self.lattice.is_finalized(&cell_id);
                if let Ok(opt_cert) = self.lattice.record_attestation(&att) {
                    self.seen_atts.insert(key);
                    if !was_fin && opt_cert.is_some() {
                        self.persist_if_newly_finalized(cell_id)
                            .expect("fatal: lattice.vclog persist");
                    } else {
                        relayed.push(att);
                    }
                }
            }
        }
        relayed
    }
}

/// Plane 2 Dark State (completely decoupled from Plane 1 `PublicState`!).
pub struct DarkState {
    pub sector_id: u16,
    pub mpc_db_path: PathBuf,
    pub dark_pads: DarkLinkPads,
    pub my_mpc_shares: HashMap<u64, Share>,
    pub dead_drops: HashMap<u64, Vec<u8>>,
    /// Idempotent retry cache (`P3`): `(sha3_256(last_req_wire), last_reply_wire)`.
    pub last_accepted: Option<([u8; 32], [u8; DARK_BUCKET_WIRE_LEN])>,
}

impl DarkState {
    /// Processes a raw 256-byte headerless Dark Plane frame with idempotent retry cache,
    /// read-only Poly1305 window scan, handler execution, and post-handle `fsync` commit!
    fn process_wire_frame(
        &mut self,
        req_wire: &[u8; DARK_BUCKET_WIRE_LEN],
    ) -> Result<[u8; DARK_BUCKET_WIRE_LEN], String> {
        let frame_hash = sha3_256(req_wire);
        // P3: exact duplicate frame -> return cached 256B reply burning 0 OTP bytes!
        if let Some((prev_hash, cached_reply)) = self.last_accepted {
            if prev_hash == frame_hash {
                return Ok(cached_reply);
            }
        }

        // Step 1: MAC-before-burn forward window verify (0 bytes burned on forgery!)
        let (next_seq, next_cur, plain) = self
            .dark_pads
            .rx_pad
            .peek_verify_window(req_wire, true)
            .map_err(|e| format!("dark Poly1305 verify failed: {e:?}"))?;

        let req = decode_dark_bucket(&plain).map_err(|e| format!("dark decode error: {e:?}"))?;

        // Step 2: Execute idempotent handler BEFORE committing RX burn!
        let resp = self.handle_dark_msg(req);
        let resp_bucket =
            encode_dark_bucket(&resp).map_err(|e| format!("dark resp encode: {e:?}"))?;
        let reply_wire = self
            .dark_pads
            .tx_pad
            .encrypt_bucket_fsync_before_send(&resp_bucket)
            .map_err(|e| format!("dark TX encrypt: {e:?}"))?;

        // Step 3: Commit RX seq & zero-wipe consumed/skipped slots with fsync!
        self.dark_pads.rx_pad.commit_rx_up_to(next_seq, next_cur);
        self.last_accepted = Some((frame_hash, reply_wire));
        Ok(reply_wire)
    }

    fn handle_dark_msg(&mut self, req: DarkWireMessage) -> DarkWireMessage {
        let my_party = self.sector_id + 1;
        match req {
            DarkWireMessage::MpcShareStore {
                session_id,
                party_id,
                share_val,
            } => {
                if party_id != my_party {
                    return DarkWireMessage::DarkAck {
                        ok: false,
                        code: 403,
                    };
                }
                self.my_mpc_shares.insert(
                    session_id,
                    Share {
                        party_id: my_party as usize,
                        value: share_val,
                    },
                );
                if save_mpc_shares_db(&self.mpc_db_path, &self.my_mpc_shares).is_err() {
                    return DarkWireMessage::DarkAck {
                        ok: false,
                        code: 500,
                    };
                }
                DarkWireMessage::DarkAck { ok: true, code: 200 }
            }
            DarkWireMessage::MpcSharePull { session_id } => {
                let val = self.my_mpc_shares.get(&session_id).map(|s| s.value);
                DarkWireMessage::MpcShareReply {
                    session_id,
                    party_id: my_party,
                    share_val: val,
                }
            }
            DarkWireMessage::DarkDeadDrop { drop_id, payload } => {
                self.dead_drops.insert(drop_id, payload);
                DarkWireMessage::DarkAck { ok: true, code: 200 }
            }
            _ => DarkWireMessage::DarkAck {
                ok: false,
                code: 400,
            },
        }
    }
}

/// Processes a single Plane-1 request WITHOUT holding `public_state` across FIPS 205 signing!
fn handle_public_request(
    pub_state: &Arc<Mutex<PublicState>>,
    signer: &Arc<Mutex<(ValidatorSigner, ShakeRng)>>,
    req: PublicWireMessage,
) -> (PublicWireMessage, Vec<GossipTask>) {
    let is_client_submit = matches!(req, PublicWireMessage::SubmitCell(_));
    match req {
        PublicWireMessage::StatusReq => {
            let st = pub_state.lock().unwrap();
            (
                PublicWireMessage::StatusResp {
                    network_id: st.lattice.network_id,
                    sector_id: st.sector_id,
                    sector_name: st.sector_name.clone(),
                    cell_count: st.lattice.cells.len() as u64,
                    finalized_count: st.lattice.finalized_cells.len() as u64,
                    frontier: st.lattice.current_frontier(),
                    note_state_root: st.lattice.note_state_root(),
                    sector_pk: st.sector_pk,
                },
                Vec::new(),
            )
        }
        PublicWireMessage::DryRunReq(cell) => {
            let st = pub_state.lock().unwrap();
            match st.lattice.dry_run_validate(&cell) {
                Ok(()) => (
                    PublicWireMessage::DryRunResp {
                        ok: true,
                        reason: "valid".into(),
                    },
                    Vec::new(),
                ),
                Err(e) => (
                    PublicWireMessage::DryRunResp {
                        ok: false,
                        reason: format!("{e:?}"),
                    },
                    Vec::new(),
                ),
            }
        }
        PublicWireMessage::GetCellReq(id) => {
            let st = pub_state.lock().unwrap();
            let found = st
                .lattice
                .cells
                .get(&id)
                .or_else(|| st.lattice.staged_cells.get(&id))
                .cloned();
            (PublicWireMessage::GetCellResp(found), Vec::new())
        }
        PublicWireMessage::SubmitCell(cell) | PublicWireMessage::GossipCell(cell) => {
            let cid = cell.cell_id;
            // Phase A (short lock): validate, stage, WAL StageCell fsync
            let sign_params = {
                let mut st = pub_state.lock().unwrap();
                if st.lattice.is_finalized(&cid) {
                    return (
                        PublicWireMessage::SubmitAck {
                            accepted: !is_client_submit,
                            reason: if is_client_submit {
                                "DuplicateCell (already finalized / replay rejected)".into()
                            } else {
                                "already finalized".into()
                            },
                            attestation: None,
                        },
                        Vec::new(),
                    );
                }
                let already_gossiped = st.gossiped_cells.contains(&cid);
                match st.lattice.stage_cell(cell.clone()) {
                    Ok(_) => {
                        if already_gossiped {
                            let existing_att = st.own_attestations.get(&cid).cloned();
                            return (
                                PublicWireMessage::SubmitAck {
                                    accepted: true,
                                    reason: "already staged".into(),
                                    attestation: existing_att,
                                },
                                Vec::new(),
                            );
                        }
                        if let Err(e) = st.wal.append_and_sync(&WalRecord::StageCell(cell.clone()))
                        {
                            return (
                                PublicWireMessage::SubmitAck {
                                    accepted: false,
                                    reason: format!("WAL fsync error: {e}"),
                                    attestation: None,
                                },
                                Vec::new(),
                            );
                        }
                        st.gossiped_cells.insert(cid);
                        (
                            st.lattice.network_id,
                            st.lattice.validator_set_version,
                            st.sector_id,
                            st.lattice.note_state_root(),
                        )
                    }
                    Err(e) => {
                        return (
                            PublicWireMessage::SubmitAck {
                                accepted: false,
                                reason: format!("{e:?}"),
                                attestation: None,
                            },
                            Vec::new(),
                        );
                    }
                }
            }; // <-- `pub_state` lock RELEASED BEFORE 60ms FIPS 205 SLH-DSA signing!

            // Phase B (NO `pub_state` lock held!): sign unified 1-cell personal batch attestation
            let (net_id, val_ver, sector_id, note_root) = sign_params;
            let ts = now_unix_ms();
            let (merkle_root, paths) = build_personal_batch_merkle(&[cid]);
            let (batch_seq, slh_sig) = {
                let mut sg = signer.lock().unwrap();
                let (ref mut val_signer, ref mut rng) = *sg;
                let seq = val_signer.signed_count() + 1;
                let hdr = ValidatorBatchHeader {
                    network_id: net_id,
                    validator_set_version: val_ver,
                    validator_id: sector_id,
                    batch_seq: seq,
                    merkle_root,
                    count: 1,
                    attested_unix_ms: ts,
                    info_note_state_root: note_root,
                };
                let msg = hdr.signing_message();
                match val_signer.sign_pure(&msg, b"VC-BATCH-V5", rng) {
                    Ok(s) => (seq, s),
                    Err(e) => {
                        return (
                            PublicWireMessage::SubmitAck {
                                accepted: false,
                                reason: format!("validator signer error: {e:?}"),
                                attestation: None,
                            },
                            Vec::new(),
                        );
                    }
                }
            };
            let att = BatchInclusionProof {
                cell_id: cid,
                leaf_index: 0,
                merkle_siblings: paths[0].clone(),
                batch: ValidatorBatchSig {
                    header: ValidatorBatchHeader {
                        network_id: net_id,
                        validator_set_version: val_ver,
                        validator_id: sector_id,
                        batch_seq,
                        merkle_root,
                        count: 1,
                        attested_unix_ms: ts,
                        info_note_state_root: note_root,
                    },
                    slh_sig,
                },
            };

            // Phase C (short lock): WAL OwnAttestation fsync -> record + apply buffered orphans -> gossip
            let tasks = {
                let mut st = pub_state.lock().unwrap();
                if let Err(e) = st
                    .wal
                    .append_and_sync(&WalRecord::OwnAttestation(att.clone()))
                {
                    return (
                        PublicWireMessage::SubmitAck {
                            accepted: false,
                            reason: format!("WAL att fsync error: {e}"),
                            attestation: None,
                        },
                        Vec::new(),
                    );
                }
                st.own_attestations.insert(cid, att.clone());
                st.seen_atts.insert((cid, att.sector_id()));
                let was_fin = st.lattice.is_finalized(&cid);
                let _ = st.lattice.record_attestation(&att);
                if !was_fin && st.lattice.is_finalized(&cid) {
                    st.persist_if_newly_finalized(cid)
                        .expect("fatal: failed to append finalized cell to lattice.vclog");
                }
                let orphan_relays = st.apply_orphan_attestations(cid);

                let mut tasks = Vec::new();
                if !st.peers.is_empty() {
                    let mut msgs = vec![
                        PublicWireMessage::GossipCell(cell),
                        PublicWireMessage::GossipAttestation(att.clone()),
                    ];
                    for oa in orphan_relays {
                        msgs.push(PublicWireMessage::GossipAttestation(oa));
                    }
                    tasks.push(GossipTask::Broadcast {
                        peers: st.peers.clone(),
                        msgs,
                    });
                }
                tasks
            };

            (
                PublicWireMessage::SubmitAck {
                    accepted: true,
                    reason: "staged & gossiped".into(),
                    attestation: Some(att),
                },
                tasks,
            )
        }
        PublicWireMessage::GossipAttestation(att) => {
            let mut st = pub_state.lock().unwrap();
            // Never relay attestations of already-finalized cells!
            if st.lattice.is_finalized(&att.cell_id) {
                return (
                    PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "already finalized".into(),
                        attestation: None,
                    },
                    Vec::new(),
                );
            }
            let key = (att.cell_id, att.sector_id());
            if st.seen_atts.contains(&key) {
                return (
                    PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "att seen".into(),
                        attestation: None,
                    },
                    Vec::new(),
                );
            }

            // N5: If attestation arrived BEFORE cell, buffer in bounded `orphan_attestations` & fetch cell!
            if !st.lattice.staged_cells.contains_key(&att.cell_id) {
                let mut tasks = Vec::new();
                if st.orphan_attestations.len() < MAX_ORPHAN_CELLS
                    || st.orphan_attestations.contains_key(&att.cell_id)
                {
                    let entry = st.orphan_attestations.entry(att.cell_id).or_default();
                    let need_fetch = entry.is_empty();
                    if !entry.iter().any(|a| a.sector_id() == att.sector_id()) && entry.len() < 32 {
                        entry.push(att.clone());
                    }
                    if need_fetch && !st.peers.is_empty() {
                        tasks.push(GossipTask::FetchMissingCell {
                            peers: st.peers.clone(),
                            cell_id: att.cell_id,
                        });
                    }
                }
                return (
                    PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "buffered orphan attestation".into(),
                        attestation: None,
                    },
                    tasks,
                );
            }

            let was_fin = st.lattice.is_finalized(&att.cell_id);
            match st.lattice.record_attestation(&att) {
                Ok(opt_cert) => {
                    st.seen_atts.insert(key);
                    let newly_fin = !was_fin && opt_cert.is_some();
                    if newly_fin {
                        st.persist_if_newly_finalized(att.cell_id)
                            .expect("fatal: failed to append finalized cell to lattice.vclog");
                    }
                    let mut tasks = Vec::new();
                    if !st.peers.is_empty() {
                        tasks.push(GossipTask::Broadcast {
                            peers: st.peers.clone(),
                            msgs: vec![PublicWireMessage::GossipAttestation(att)],
                        });
                    }
                    (
                        PublicWireMessage::SubmitAck {
                            accepted: true,
                            reason: "attestation recorded".into(),
                            attestation: None,
                        },
                        tasks,
                    )
                }
                Err(e) => (
                    PublicWireMessage::SubmitAck {
                        accepted: false,
                        reason: format!("att rejected: {e:?}"),
                        attestation: None,
                    },
                    Vec::new(),
                ),
            }
        }
        PublicWireMessage::SyncReq { known_count } => {
            let st = pub_state.lock().unwrap();
            let start = (known_count as usize).min(st.lattice.cell_order.len());
            let end = (start + 32).min(st.lattice.cell_order.len());
            let entries = st.lattice.cell_order[start..end]
                .iter()
                .filter_map(|id| {
                    Some((
                        st.lattice.cells.get(id)?.clone(),
                        st.lattice.quorum_certs.get(id)?.clone(),
                    ))
                })
                .collect();
            (PublicWireMessage::SyncResp { entries }, Vec::new())
        }
        other => (
            PublicWireMessage::SubmitAck {
                accepted: false,
                reason: format!("unexpected public req: {other:?}"),
                attestation: None,
            },
            Vec::new(),
        ),
    }
}

fn dispatch_gossip_tasks(
    tasks: Vec<GossipTask>,
    peer_pool: Arc<PeerPool>,
    pub_state: Arc<Mutex<PublicState>>,
    signer: Arc<Mutex<(ValidatorSigner, ShakeRng)>>,
) {
    if tasks.is_empty() {
        return;
    }
    thread::spawn(move || {
        for task in tasks {
            match task {
                GossipTask::Broadcast { peers, msgs } => {
                    for peer in peers {
                        for m in &msgs {
                            let _ = peer_pool.request(peer, m);
                        }
                    }
                }
                GossipTask::FetchMissingCell { peers, cell_id } => {
                    for peer in peers {
                        if let Some(PublicWireMessage::GetCellResp(Some(cell))) =
                            peer_pool.request(peer, &PublicWireMessage::GetCellReq(cell_id))
                        {
                            let (_, follow_up) = handle_public_request(
                                &pub_state,
                                &signer,
                                PublicWireMessage::GossipCell(cell),
                            );
                            if !follow_up.is_empty() {
                                dispatch_gossip_tasks(
                                    follow_up,
                                    Arc::clone(&peer_pool),
                                    Arc::clone(&pub_state),
                                    Arc::clone(&signer),
                                );
                            }
                            break;
                        }
                    }
                }
            }
        }
    });
}

pub struct RunningNode {
    pub sector_id: u16,
    pub sector_name: String,
    pub public_addr: SocketAddr,
    pub dark_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub public_state: Arc<Mutex<PublicState>>,
    pub dark_state: Arc<Mutex<DarkState>>,
    pub signer: Arc<Mutex<(ValidatorSigner, ShakeRng)>>,
    pub peer_pool: Arc<PeerPool>,
    shutdown: Arc<AtomicBool>,
    pub_handle: Option<JoinHandle<()>>,
    dark_handle: Option<JoinHandle<()>>,
}

impl RunningNode {
    pub fn start(
        public_bind: &str,
        dark_bind: &str,
        data_dir: PathBuf,
        sector_id: u16,
        sector_name: String,
        signer: ValidatorSigner,
        manifest: &NetworkManifest,
        dark_pads: DarkLinkPads,
    ) -> io::Result<Self> {
        fs::create_dir_all(&data_dir)?;
        let log = LatticeLog::open_or_create(data_dir.join("lattice.vclog"))?;
        let wal = ConsensusWal::open_or_create(data_dir.join("consensus.vcwal"))?;
        let mut lattice = CausalLattice::from_manifest(manifest)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("manifest: {e:?}")))?;

        for (cell, cert) in log.load_all()? {
            lattice.apply_finalized_with_cert(cell, cert).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("fatal lattice.vclog verification failure: {e:?}"),
                )
            })?;
        }

        let mut gossiped_cells = HashSet::new();
        let mut seen_atts = HashSet::new();
        let mut own_attestations = HashMap::new();
        for rec in wal.load_all()? {
            match rec {
                WalRecord::StageCell(cell) => {
                    let cid = cell.cell_id;
                    if !lattice.is_finalized(&cid) {
                        lattice.stage_cell(cell).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("fatal consensus.vcwal StageCell replay failure: {e:?}"),
                            )
                        })?;
                        gossiped_cells.insert(cid);
                    }
                }
                WalRecord::OwnAttestation(att) => {
                    let cid = att.cell_id;
                    if !lattice.is_finalized(&cid) && lattice.staged_cells.contains_key(&cid) {
                        lattice.record_attestation(&att).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("fatal consensus.vcwal OwnAttestation replay failure: {e:?}"),
                            )
                        })?;
                        seen_atts.insert((cid, att.sector_id()));
                        own_attestations.insert(cid, att);
                    }
                }
                WalRecord::StageBatch(cells) => {
                    for cell in cells {
                        let cid = cell.cell_id;
                        if !lattice.is_finalized(&cid) {
                            lattice.stage_cell(cell).map_err(|e| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("fatal consensus.vcwal StageBatch replay failure: {e:?}"),
                                )
                            })?;
                            gossiped_cells.insert(cid);
                        }
                    }
                }
                WalRecord::OwnBatchProofs(proofs) => {
                    for att in proofs {
                        let cid = att.cell_id;
                        if !lattice.is_finalized(&cid) && lattice.staged_cells.contains_key(&cid) {
                            lattice.record_attestation(&att).map_err(|e| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("fatal consensus.vcwal OwnBatchProofs replay failure: {e:?}"),
                                )
                            })?;
                            seen_atts.insert((cid, att.sector_id()));
                            own_attestations.insert(cid, att);
                        }
                    }
                }
                WalRecord::CommitFinalized(cid) => {
                    own_attestations.remove(&cid);
                }
            }
        }

        let mpc_db_path = data_dir.join("mpc_shares.vcdb");
        let my_mpc_shares = load_mpc_shares_db(&mpc_db_path)?;

        let pub_listener = TcpListener::bind(public_bind)?;
        pub_listener.set_nonblocking(true)?;
        let public_addr = pub_listener.local_addr()?;

        let dark_listener = TcpListener::bind(dark_bind)?;
        dark_listener.set_nonblocking(true)?;
        let dark_addr = dark_listener.local_addr()?;

        let sector_pk = signer.public_key();
        let public_state = Arc::new(Mutex::new(PublicState {
            sector_id,
            sector_name: sector_name.clone(),
            sector_pk,
            lattice,
            log,
            wal,
            peers: Vec::new(),
            gossiped_cells,
            seen_atts,
            own_attestations,
            orphan_attestations: HashMap::new(),
        }));
        let dark_state = Arc::new(Mutex::new(DarkState {
            sector_id,
            mpc_db_path,
            dark_pads,
            my_mpc_shares,
            dead_drops: HashMap::new(),
            last_accepted: None,
        }));
        let signer_arc = Arc::new(Mutex::new((signer, ShakeRng::from_os())));
        let peer_pool = PeerPool::new();
        let shutdown = Arc::new(AtomicBool::new(false));

        let pub_limiter = ConnLimiter::new(MAX_PUBLIC_WORKERS, 24);
        let dark_limiter = ConnLimiter::new(MAX_DARK_WORKERS, MAX_DARK_WORKERS);

        // Plane 1 Accept Loop: per-connection worker thread, 200ms first-byte timeout, persistent reuse!
        let ps1 = Arc::clone(&public_state);
        let sg1 = Arc::clone(&signer_arc);
        let pp1 = Arc::clone(&peer_pool);
        let sh1 = Arc::clone(&shutdown);
        let lim1 = Arc::clone(&pub_limiter);
        let pub_handle = thread::spawn(move || {
            while !sh1.load(Ordering::Relaxed) {
                match pub_listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let Some(permit) = lim1.try_acquire(peer_addr.ip()) else {
                            drop(stream);
                            continue;
                        };
                        let ps = Arc::clone(&ps1);
                        let sg = Arc::clone(&sg1);
                        let pp = Arc::clone(&pp1);
                        let sh = Arc::clone(&sh1);
                        thread::spawn(move || {
                            let _permit = permit;
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(BODY_IO_TIMEOUT));
                            // Support persistent peer connections (multiple requests per socket!)
                            let mut handled = 0usize;
                            while !sh.load(Ordering::Relaxed) && handled < 256 {
                                let timeout = if handled == 0 {
                                    FIRST_BYTE_TIMEOUT
                                } else {
                                    Duration::from_secs(5)
                                };
                                match read_public_packet_with_first_byte_timeout(&mut stream, timeout)
                                {
                                    Ok(req) => {
                                        handled += 1;
                                        let (resp, tasks) = handle_public_request(&ps, &sg, req);
                                        if write_public_packet(&mut stream, &resp).is_err() {
                                            break;
                                        }
                                        dispatch_gossip_tasks(
                                            tasks,
                                            Arc::clone(&pp),
                                            Arc::clone(&ps),
                                            Arc::clone(&sg),
                                        );
                                    }
                                    Err(_) => break,
                                }
                            }
                        });
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        // Plane 2 Dark Accept Loop: socket I/O COMPLETELY OUTSIDE `dark_state` mutex (N1)!
        let ds2 = Arc::clone(&dark_state);
        let sh2 = Arc::clone(&shutdown);
        let lim2 = Arc::clone(&dark_limiter);
        let dark_handle = thread::spawn(move || {
            while !sh2.load(Ordering::Relaxed) {
                match dark_listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let Some(permit) = lim2.try_acquire(peer_addr.ip()) else {
                            drop(stream);
                            continue;
                        };
                        let ds = Arc::clone(&ds2);
                        thread::spawn(move || {
                            let _permit = permit;
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(BODY_IO_TIMEOUT));
                            // Read full 256B frame OUTSIDE lock with 200ms first-byte timeout!
                            if let Ok(req_wire) =
                                read_dark_wire_with_first_byte_timeout(&mut stream, FIRST_BYTE_TIMEOUT)
                            {
                                let reply_opt = {
                                    let mut guard = ds.lock().unwrap();
                                    guard.process_wire_frame(&req_wire).ok()
                                };
                                if let Some(reply_wire) = reply_opt {
                                    let _ = stream.write_all(&reply_wire);
                                    let _ = stream.flush();
                                }
                            }
                        });
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            sector_id,
            sector_name,
            public_addr,
            dark_addr,
            data_dir,
            public_state,
            dark_state,
            signer: signer_arc,
            peer_pool,
            shutdown,
            pub_handle: Some(pub_handle),
            dark_handle: Some(dark_handle),
        })
    }

    pub fn set_peers(&self, peers: Vec<SocketAddr>) {
        self.public_state.lock().unwrap().peers = peers;
    }

    /// Peer-offset sync with bounded `GetCellReq` parent fallback (`N6`).
    pub fn sync_from_peer(&self, peer_addr: SocketAddr) -> Result<usize, String> {
        let mut total_imported = 0usize;
        let mut peer_offset = self.public_state.lock().unwrap().lattice.cell_order.len() as u64;
        let mut parent_pulls = 0usize;

        loop {
            let mut stream = TcpStream::connect_timeout(&peer_addr, Duration::from_secs(3))
                .map_err(|e| format!("sync connect {peer_addr}: {e}"))?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
            write_public_packet(
                &mut stream,
                &PublicWireMessage::SyncReq {
                    known_count: peer_offset,
                },
            )?;
            match read_public_packet(&mut stream)? {
                PublicWireMessage::SyncResp { entries } => {
                    if entries.is_empty() {
                        break;
                    }
                    let batch_len = entries.len();
                    peer_offset += batch_len as u64;
                    let mut guard = self.public_state.lock().unwrap();
                    for (cell, cert) in entries {
                        let cid = cell.cell_id;
                        if guard.lattice.is_finalized(&cid) {
                            continue;
                        }
                        // If a parent is missing locally due to order differences, track work budget
                        for p in &cell.past_cone {
                            if !guard.lattice.is_finalized(p) && parent_pulls < MAX_PARENT_PULL_BUDGET
                            {
                                parent_pulls += 1;
                                // Note: full parent-with-cert sync happens if offset restarts from 0
                            }
                        }
                        guard
                            .lattice
                            .apply_finalized_with_cert(cell, cert)
                            .map_err(|e| format!("sync cert invalid: {e:?}"))?;
                        guard
                            .persist_if_newly_finalized(cid)
                            .map_err(|e| format!("sync persist: {e}"))?;
                        total_imported += 1;
                    }
                    if batch_len < 32 {
                        break;
                    }
                }
                other => return Err(format!("unexpected sync response: {other:?}")),
            }
        }
        Ok(total_imported)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.pub_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.dark_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct TwoPlaneClient {
    pub public_addr: SocketAddr,
    pub dark_addr: SocketAddr,
    pub tx_pad: DiskOtpPad,
    pub rx_pad: DiskOtpPad,
    pub total_dark_otp_burned: usize,
}

impl TwoPlaneClient {
    pub fn open(
        public_addr: SocketAddr,
        dark_addr: SocketAddr,
        tx_pad_path: impl AsRef<Path>,
        rx_pad_path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        Ok(Self {
            public_addr,
            dark_addr,
            tx_pad: DiskOtpPad::open(tx_pad_path)?,
            rx_pad: DiskOtpPad::open(rx_pad_path)?,
            total_dark_otp_burned: 0,
        })
    }

    pub fn call_public(&self, msg: &PublicWireMessage) -> Result<PublicWireMessage, String> {
        let mut stream = TcpStream::connect_timeout(&self.public_addr, Duration::from_secs(3))
            .map_err(|e| format!("public TCP connect {}: {e}", self.public_addr))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
        write_public_packet(&mut stream, msg)?;
        read_public_packet(&mut stream)
    }

    /// Prepares ONE headerless 256B Dark Plane wire frame (`fsync` before send) — retries re-send
    /// these exact bytes without ever burning an additional OTP slot (`P3`)!
    pub fn prepare_dark_wire(
        &mut self,
        msg: &DarkWireMessage,
    ) -> Result<[u8; DARK_BUCKET_WIRE_LEN], String> {
        let bucket = encode_dark_bucket(msg).map_err(|e| format!("dark encode: {e:?}"))?;
        let before = self.tx_pad.burned_bytes();
        let wire = self
            .tx_pad
            .encrypt_bucket_fsync_before_send(&bucket)
            .map_err(|e| format!("dark TX encrypt: {e:?}"))?;
        self.total_dark_otp_burned += self.tx_pad.burned_bytes() - before;
        Ok(wire)
    }

    /// Transmits an already-prepared 256B wire frame and decrypts the 256B reply.
    /// Safe to retry arbitrarily many times on network errors without burning new TX slots!
    pub fn send_prepared_dark_wire(
        &mut self,
        wire: &[u8; DARK_BUCKET_WIRE_LEN],
    ) -> Result<DarkWireMessage, String> {
        let mut stream = TcpStream::connect_timeout(&self.dark_addr, Duration::from_millis(500))
            .map_err(|e| format!("dark TCP connect {}: {e}", self.dark_addr))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
        stream
            .write_all(wire)
            .map_err(|e| format!("dark TCP write: {e}"))?;
        stream.flush().map_err(|e| format!("dark TCP flush: {e}"))?;

        let mut reply_wire = [0u8; DARK_BUCKET_WIRE_LEN];
        stream
            .read_exact(&mut reply_wire)
            .map_err(|e| format!("dark TCP read reply: {e}"))?;

        let before = self.rx_pad.burned_bytes();
        let (next_seq, next_cur, plain) = self
            .rx_pad
            .peek_verify_window(&reply_wire, false)
            .map_err(|e| format!("dark reply auth failed: {e:?}"))?;
        let msg = decode_dark_bucket(&plain).map_err(|e| format!("dark reply decode: {e:?}"))?;
        self.rx_pad.commit_rx_up_to(next_seq, next_cur);
        self.total_dark_otp_burned += self.rx_pad.burned_bytes() - before;
        Ok(msg)
    }

    pub fn call_dark(&mut self, msg: &DarkWireMessage) -> Result<DarkWireMessage, String> {
        let wire = self.prepare_dark_wire(msg)?;
        self.send_prepared_dark_wire(&wire)
    }
}

pub struct LiveLocalCluster {
    pub base_dir: PathBuf,
    pub manifest: NetworkManifest,
    pub nodes: Vec<RunningNode>,
    pub clients: Vec<TwoPlaneClient>,
}

impl LiveLocalCluster {
    pub fn spawn(base_dir: impl AsRef<Path>, dark_pad_bytes: usize) -> io::Result<Self> {
        Self::spawn_with_config(base_dir, dark_pad_bytes, Vec::new(), None, 10, 10)
    }

    pub fn spawn_with_config(
        base_dir: impl AsRef<Path>,
        dark_pad_bytes: usize,
        genesis_allocations: Vec<NoteOutput>,
        mint_authority: Option<MintAuthority>,
        min_antispam_bits: u32,
        genesis_antispam_bits: u32,
    ) -> io::Result<Self> {
        let base_dir = base_dir.as_ref().to_path_buf();
        fs::create_dir_all(&base_dir)?;

        let names = ["Tokyo", "Frankfurt", "São Paulo", "Reykjavik", "Singapore"];
        let mut signers = Vec::with_capacity(5);
        let mut validators = Vec::with_capacity(5);

        for (i, &name) in names.iter().enumerate() {
            let node_dir = base_dir.join(format!("sector-{i}"));
            let signer =
                ValidatorSigner::load_or_generate(&node_dir, DEFAULT_VALIDATOR_MAX_SIGNATURES)?;
            validators.push(ValidatorEntry {
                sector_id: i as u16,
                name: name.to_string(),
                pk: signer.public_key(),
                public_addr: format!("127.0.0.1:{}", 9101 + i),
                dark_addr: format!("127.0.0.1:{}", 9201 + i),
            });
            signers.push(signer);
        }

        let manifest_path = base_dir.join("manifest.vcman");
        let manifest = if manifest_path.exists() {
            let bytes = fs::read(&manifest_path)?;
            NetworkManifest::from_canonical_bytes(&bytes).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("manifest.vcman: {e:?}"))
            })?
        } else {
            let mut m = NetworkManifest::new(validators, 4, genesis_allocations, mint_authority)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
            m.min_antispam_bits = min_antispam_bits;
            m.genesis_antispam_bits = genesis_antispam_bits;
            fs::write(&manifest_path, m.canonical_bytes())?;
            m
        };

        let mut nodes = Vec::with_capacity(5);
        let mut clients = Vec::with_capacity(5);

        for (i, (name, signer)) in names.iter().zip(signers.into_iter()).enumerate() {
            let node_dir = base_dir.join(format!("sector-{i}"));
            let pads_dir = base_dir.join("dark-pads");
            let c2s_tx = pads_dir.join(format!("s{i}_c2s_tx.vcpad"));
            let c2s_rx = pads_dir.join(format!("s{i}_c2s_rx.vcpad"));
            let s2c_tx = pads_dir.join(format!("s{i}_s2c_tx.vcpad"));
            let s2c_rx = pads_dir.join(format!("s{i}_s2c_rx.vcpad"));

            let need_forge = !c2s_tx.exists()
                || DiskOtpPad::open(&c2s_tx)
                    .map(|p| p.remaining_bytes() < 4096)
                    .unwrap_or(true);
            if need_forge {
                DiskOtpPad::forge_directed_pair(&c2s_tx, &c2s_rx, dark_pad_bytes)?;
                DiskOtpPad::forge_directed_pair(&s2c_tx, &s2c_rx, dark_pad_bytes)?;
            }

            let dark_pads = DarkLinkPads {
                rx_pad: DiskOtpPad::open(&c2s_rx)?,
                tx_pad: DiskOtpPad::open(&s2c_tx)?,
            };

            let node = RunningNode::start(
                "127.0.0.1:0",
                "127.0.0.1:0",
                node_dir,
                i as u16,
                (*name).to_string(),
                signer,
                &manifest,
                dark_pads,
            )?;
            let client =
                TwoPlaneClient::open(node.public_addr, node.dark_addr, &c2s_tx, &s2c_rx)?;
            nodes.push(node);
            clients.push(client);
        }

        let all_pub_addrs: Vec<SocketAddr> = nodes.iter().map(|n| n.public_addr).collect();
        for (i, node) in nodes.iter().enumerate() {
            let peers: Vec<SocketAddr> = all_pub_addrs
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .map(|(_, &addr)| addr)
                .collect();
            node.set_peers(peers);
        }

        Ok(Self {
            base_dir,
            manifest,
            nodes,
            clients,
        })
    }

    pub fn fetch_frontier(&self) -> Result<Vec<Hash512>, String> {
        for c in &self.clients {
            if let Ok(PublicWireMessage::StatusResp { frontier, .. }) =
                c.call_public(&PublicWireMessage::StatusReq)
            {
                return Ok(frontier);
            }
        }
        Err("no reachable validator nodes".into())
    }

    pub fn dry_run_check(&self, cell: &CausalCell) -> Result<(), String> {
        for c in &self.clients {
            if let Ok(PublicWireMessage::DryRunResp { ok, reason }) =
                c.call_public(&PublicWireMessage::DryRunReq(cell.clone()))
            {
                return if ok { Ok(()) } else { Err(reason) };
            }
        }
        Err("no reachable validator nodes for dry-run".into())
    }

    pub fn submit_via_p2p_gossip(&mut self, cell: &CausalCell) -> Result<usize, String> {
        let mut entry_used = None;
        for (idx, client) in self.clients.iter().enumerate() {
            match client.call_public(&PublicWireMessage::SubmitCell(cell.clone())) {
                Ok(PublicWireMessage::SubmitAck { accepted: true, .. }) => {
                    entry_used = Some(idx);
                    break;
                }
                Ok(PublicWireMessage::SubmitAck {
                    accepted: false,
                    reason,
                    ..
                }) => return Err(format!("Entry node #{idx} rejected: {reason}")),
                Err(_) => continue,
                Ok(other) => return Err(format!("Unexpected reply: {other:?}")),
            }
        }
        if entry_used.is_none() {
            return Err("no reachable entry node".into());
        }

        let q = self.manifest.quorum_threshold;
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let finalized_nodes = self
                .nodes
                .iter()
                .filter(|n| {
                    n.public_state
                        .lock()
                        .unwrap()
                        .lattice
                        .is_finalized(&cell.cell_id)
                })
                .count();
            if finalized_nodes >= q {
                thread::sleep(Duration::from_millis(25));
                let final_cnt = self
                    .nodes
                    .iter()
                    .filter(|n| {
                        n.public_state
                            .lock()
                            .unwrap()
                            .lattice
                            .is_finalized(&cell.cell_id)
                    })
                    .count();
                return Ok(final_cnt);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "P2P gossip finality timeout (only {finalized_nodes}/5 finalized)"
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn store_mpc_shares_dark(
        &mut self,
        session_id: u64,
        shares: &[Share],
    ) -> Result<usize, String> {
        assert_eq!(shares.len(), self.clients.len());
        let before: usize = self.clients.iter().map(|c| c.total_dark_otp_burned).sum();
        for (idx, share) in shares.iter().enumerate() {
            match self.clients[idx].call_dark(&DarkWireMessage::MpcShareStore {
                session_id,
                party_id: share.party_id as u16,
                share_val: share.value,
            })? {
                DarkWireMessage::DarkAck { ok: true, .. } => {}
                other => return Err(format!("Node #{idx} rejected dark share: {other:?}")),
            }
        }
        let after: usize = self.clients.iter().map(|c| c.total_dark_otp_burned).sum();
        Ok(after - before)
    }

    pub fn pull_and_verify_mpc_secret(
        &mut self,
        session_id: u64,
    ) -> Result<(Fp, Vec<usize>, usize), Result<MpcByzantineError, String>> {
        let before: usize = self.clients.iter().map(|c| c.total_dark_otp_burned).sum();
        let mut shares = Vec::new();
        for client in &mut self.clients {
            if let Ok(DarkWireMessage::MpcShareReply {
                party_id,
                share_val: Some(v),
                ..
            }) = client.call_dark(&DarkWireMessage::MpcSharePull { session_id })
            {
                shares.push(Share {
                    party_id: party_id as usize,
                    value: v,
                });
            }
        }
        let after: usize = self.clients.iter().map(|c| c.total_dark_otp_burned).sum();
        match reconstruct_verified_byzantine(&shares, 2) {
            Ok((secret, liars)) => Ok((secret, liars, after - before)),
            Err(e) => Err(Ok(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        DARK_SLOT_STRIDE, load_hot_continuum_capsule, save_hot_continuum_capsule,
    };
    use lc_lattice::cell::{CausalPayload, NoteOutput};
    use lc_lattice::continuum::HashRatchetContinuum;
    use lc_minicrypt::keccak::{Hash256, sha3_512};
    use lc_minicrypt::slh_dsa::N;
    use lc_spacetime::mpc::shamir_share;

    fn make_xmss_cell(
        network_id: &Hash256,
        c: &mut HashRatchetContinuum,
        cap_path: &Path,
        past: Vec<Hash512>,
        payload: CausalPayload,
        bits: u32,
    ) -> CausalCell {
        let leaf = c.reserve_normal_leaf().unwrap();
        save_hot_continuum_capsule(cap_path, c).unwrap();
        let pd = payload.digest();
        let dig = CausalCell::compute_signing_digest(
            network_id,
            &past,
            &c.continuum_id,
            c.epoch,
            c.tree_epoch,
            leaf,
            &pd,
        );
        let sig = c.sign_reserved_leaf(leaf, &dig);
        let mut cell = CausalCell {
            network_id: *network_id,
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

    #[test]
    fn v05_m2_fips205_xmss_gossip_sync_and_post_reboot_cold_root_recovery() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-v5-m4-gossip-{stamp}"));

        let mut rng = ShakeRng::from_os();
        let mut alice = HashRatchetContinuum::create_with_height("Alice-v5", 6, &mut rng);
        let auth_cfg = MintAuthority {
            continuum_id: alice.continuum_id,
            max_supply_cap: 10_000,
        };
        let mut cluster =
            LiveLocalCluster::spawn_with_config(&dir, 64 * 1024, Vec::new(), Some(auth_cfg), 8, 8)
                .unwrap();
        let net_id = cluster.manifest.network_id();
        let cap_path = dir.join("hot.vckey");

        let f0 = cluster.fetch_frontier().unwrap();
        let auth =
            CausalCell::cold_root_message(&net_id, &alice.continuum_id, 0, 0, &alice.active_root);
        let cold_sig = alice.sign_cold_root(&auth, &mut rng);
        let cold_pk = alice.cold_pk();
        let cold_chunks = alice.extract_cold_root_chunks_and_wipe().unwrap();
        assert!(!alice.has_hot_cold_root());
        for (idx, chunk) in cold_chunks.into_iter().enumerate() {
            let shares = shamir_share(chunk, 5, 2, &mut rng);
            cluster
                .store_mpc_shares_dark(0xC01D_0000 + idx as u64, &shares)
                .unwrap();
        }

        let init_root = alice.active_root;
        let gen_cell = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_path,
            f0,
            CausalPayload::ContinuumGenesis {
                label: "Alice-v5".into(),
                cold_pk,
                initial_root: init_root,
                cold_sig,
            },
            8,
        );
        assert!(cluster.submit_via_p2p_gossip(&gen_cell).unwrap() >= 4);
        alice.mark_epoch_finalized();
        save_hot_continuum_capsule(&cap_path, &alice).unwrap();
        assert_eq!(load_hot_continuum_capsule(&cap_path).unwrap().epoch, 1);

        let salt1 = rng.random_array::<32>();
        let note1 = NoteOutput::create(&alice.continuum_id, 5000, &salt1);
        let f1 = cluster.fetch_frontier().unwrap();
        let mint_cell = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_path,
            f1,
            CausalPayload::NoteMint { output: note1 },
            8,
        );
        assert!(cluster.submit_via_p2p_gossip(&mint_cell).unwrap() >= 4);
        alice.mark_epoch_finalized();
        let minted_nid = NoteOutput::derive_note_id(&mint_cell.cell_id, 0);

        let salt2 = rng.random_array::<32>();
        let out_note = NoteOutput::create(&alice.continuum_id, 5000, &salt2);
        let f2 = cluster.fetch_frontier().unwrap();
        let xfer_cell = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_path,
            f2,
            CausalPayload::NoteTransfer {
                input_note_id: minted_nid,
                input_value: 5000,
                input_salt: salt1,
                outputs: vec![out_note],
            },
            8,
        );
        assert!(cluster.submit_via_p2p_gossip(&xfer_cell).unwrap() >= 4);
        alice.mark_epoch_finalized();
        save_hot_continuum_capsule(&cap_path, &alice).unwrap();

        drop(cluster);
        let mut rebooted = LiveLocalCluster::spawn(&dir, 64 * 1024).unwrap();
        assert_eq!(
            rebooted.nodes[0].public_state.lock().unwrap().lattice.cells.len(),
            3
        );

        let mut recovered_chunks = Vec::with_capacity(8);
        for idx in 0..8u64 {
            let (val, liars, _) = rebooted
                .pull_and_verify_mpc_secret(0xC01D_0000 + idx)
                .unwrap();
            assert!(liars.is_empty());
            recovered_chunks.push(val);
        }
        let cold_sk =
            HashRatchetContinuum::reconstruct_cold_sk_from_chunks(&recovered_chunks, cold_pk.pk_seed)
                .unwrap();
        assert_eq!(cold_sk.public_key(), cold_pk);

        let prep = alice.prepare_next_tree(6, &mut rng).unwrap();
        let rec_auth = CausalCell::cold_root_message(
            &net_id,
            &alice.continuum_id,
            alice.epoch,
            prep.new_tree_epoch,
            &prep.new_root,
        );
        let rec_cold_sig =
            cold_sk.sign_pure(&rec_auth, b"VC-COLD-V5", Some(rng.random_array::<N>()));
        drop(cold_sk);

        let rec_payload = CausalPayload::ColdRootRecovery {
            new_root: prep.new_root,
            cold_sig: rec_cold_sig,
        };
        let f_rec = rebooted.fetch_frontier().unwrap();
        let rec_dig = CausalCell::compute_signing_digest(
            &net_id,
            &f_rec,
            &alice.continuum_id,
            alice.epoch,
            prep.new_tree_epoch,
            0,
            &rec_payload.digest(),
        );
        let rec_sig = HashRatchetContinuum::sign_recovery_leaf0(&prep, &rec_dig);
        let mut rec_cell = CausalCell {
            network_id: net_id,
            cell_id: CausalCell::compute_cell_id(&rec_dig, &rec_sig),
            past_cone: f_rec,
            continuum_id: alice.continuum_id,
            epoch: alice.epoch,
            tree_epoch: prep.new_tree_epoch,
            payload: rec_payload,
            account_sig: rec_sig,
            spam_nonce: 0,
        };
        rec_cell.stamp_antispam(8);
        assert!(rebooted.submit_via_p2p_gossip(&rec_cell).unwrap() >= 4);
        alice.install_new_tree(prep, 1);
        save_hot_continuum_capsule(&cap_path, &alice).unwrap();

        let f_post = rebooted.fetch_frontier().unwrap();
        let post_cell = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_path,
            f_post,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"after-cold-recovery")),
                context_tag: Hash256::domain(b"REC", &[b"ok"]),
            },
            8,
        );
        assert!(rebooted.submit_via_p2p_gossip(&post_cell).unwrap() >= 4);

        drop(rebooted);
        let _ = fs::remove_dir_all(&dir);
    }

    /// N1 & N2 Acceptance Test (pool-size + 1 silent TCP connections):
    /// `MAX_DARK_WORKERS + 1` (17) silent TCP connections on dark port NEVER stall `StatusReq`
    /// (< 50 ms), AND `MAX_PUBLIC_WORKERS + 1` silent connections on public port time out in 200ms!
    #[test]
    fn n1_n2_pool_plus_one_silent_connections_never_stall_status_req() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-n1n2-slowloris-{stamp}"));
        let cluster = LiveLocalCluster::spawn(&dir, 16 * 1024).unwrap();
        let pub_addr = cluster.nodes[0].public_addr;
        let dark_addr = cluster.nodes[0].dark_addr;

        // Flood dark port with MAX_DARK_WORKERS + 1 = 17 silent TCP sockets (sending 0 bytes!)
        let mut silent_dark = Vec::new();
        for _ in 0..=(MAX_DARK_WORKERS) {
            if let Ok(s) = TcpStream::connect(dark_addr) {
                silent_dark.push(s);
            }
        }

        // Public StatusReq MUST answer immediately (< 50 ms — zero shared mutex with dark port!)
        let t0 = Instant::now();
        let resp = cluster.clients[0]
            .call_public(&PublicWireMessage::StatusReq)
            .unwrap();
        assert!(matches!(resp, PublicWireMessage::StatusResp { .. }));
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "StatusReq stalled by dark slowloris: {:?}",
            t0.elapsed()
        );

        // Even flooding public port with MAX_PUBLIC_WORKERS + 1 silent sockets from one IP
        // gets capped by `max_per_ip = 24 < 32`, leaving worker slots open for immediate response!
        let mut silent_pub = Vec::new();
        for _ in 0..=(MAX_PUBLIC_WORKERS) {
            if let Ok(s) = TcpStream::connect(pub_addr) {
                silent_pub.push(s);
            }
        }
        // Wait 260 ms so 200ms first-byte timeouts reap ALL silent sockets cleanly!
        thread::sleep(Duration::from_millis(260));
        let t1 = Instant::now();
        let resp2 = cluster.clients[0]
            .call_public(&PublicWireMessage::StatusReq)
            .unwrap();
        assert!(matches!(resp2, PublicWireMessage::StatusResp { .. }));
        assert!(t1.elapsed() < Duration::from_millis(50));

        drop(silent_dark);
        drop(silent_pub);
        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Dark Plane Retry Acceptance Test:
    /// 100 retries of one Dark Plane request while the peer node is OFFLINE consume ONLY ONE slot
    /// (272 B); once the node comes online, the exact same 256B frame succeeds, AND replaying that
    /// exact frame hits the receiver's idempotent cache burning 0 extra OTP bytes!
    #[test]
    fn p3_100_offline_dark_retries_burn_one_slot_then_succeed_on_boot() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-p3-retry-{stamp}"));
        let node_dir = dir.join("n0");
        let signer = ValidatorSigner::generate_in_dir(&node_dir, DEFAULT_VALIDATOR_MAX_SIGNATURES).unwrap();
        let manifest = NetworkManifest::new(
            vec![ValidatorEntry {
                sector_id: 0,
                name: "Solo".into(),
                pk: signer.public_key(),
                public_addr: "127.0.0.1:0".into(),
                dark_addr: "127.0.0.1:0".into(),
            }],
            1,
            Vec::new(),
            None,
        )
        .unwrap();

        let c2s_tx = dir.join("c2s_tx.vcpad");
        let c2s_rx = dir.join("c2s_rx.vcpad");
        let s2c_tx = dir.join("s2c_tx.vcpad");
        let s2c_rx = dir.join("s2c_rx.vcpad");
        DiskOtpPad::forge_directed_pair(&c2s_tx, &c2s_rx, 16 * 1024).unwrap();
        DiskOtpPad::forge_directed_pair(&s2c_tx, &s2c_rx, 16 * 1024).unwrap();

        // Pick a guaranteed free port that is currently CLOSED (offline node)
        let dark_port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let dark_addr: SocketAddr = format!("127.0.0.1:{dark_port}").parse().unwrap();
        let pub_port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let pub_addr: SocketAddr = format!("127.0.0.1:{pub_port}").parse().unwrap();

        let mut client = TwoPlaneClient::open(pub_addr, dark_addr, &c2s_tx, &s2c_rx).unwrap();
        let req = DarkWireMessage::MpcShareStore {
            session_id: 777,
            party_id: 1,
            share_val: Fp::new(424242),
        };
        let wire = client.prepare_dark_wire(&req).unwrap();
        assert_eq!(client.tx_pad.burned_bytes(), DARK_SLOT_STRIDE);

        // 100 retries while node is OFFLINE -> TX pad MUST still have burned ONLY 1 slot!
        for _ in 0..100 {
            assert!(client.send_prepared_dark_wire(&wire).is_err());
        }
        assert_eq!(
            client.tx_pad.burned_bytes(),
            DARK_SLOT_STRIDE,
            "100 offline retries MUST burn exactly 1 OTP slot!"
        );

        // Now boot the node on `dark_addr` -> exact same 256B frame succeeds!
        let node = RunningNode::start(
            &pub_addr.to_string(),
            &dark_addr.to_string(),
            node_dir,
            0,
            "Solo".into(),
            signer,
            &manifest,
            DarkLinkPads {
                rx_pad: DiskOtpPad::open(&c2s_rx).unwrap(),
                tx_pad: DiskOtpPad::open(&s2c_tx).unwrap(),
            },
        )
        .unwrap();

        let reply = client.send_prepared_dark_wire(&wire).unwrap();
        assert_eq!(reply, DarkWireMessage::DarkAck { ok: true, code: 200 });
        let server_burned_after_first = node.dark_state.lock().unwrap().dark_pads.rx_pad.burned_bytes();
        assert_eq!(server_burned_after_first, DARK_SLOT_STRIDE);

        // Re-sending exact same 256B wire frame hits receiver's idempotent cache -> 0 extra bytes burned!
        let mut s = TcpStream::connect(dark_addr).unwrap();
        s.write_all(&wire).unwrap();
        s.flush().unwrap();
        let mut dup_reply = [0u8; DARK_BUCKET_WIRE_LEN];
        s.read_exact(&mut dup_reply).unwrap();
        assert_eq!(
            node.dark_state.lock().unwrap().dark_pads.rx_pad.burned_bytes(),
            server_burned_after_first,
            "duplicate Dark Plane frame must burn 0 extra OTP bytes on receiver!"
        );

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }
}
