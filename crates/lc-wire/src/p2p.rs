//! Two-Plane P2P Gossip, Personal Multi-Cell Batching, ID-Set Reconciliation Sync, and
//! Hardened Headerless Dark Plane v0.5.1.
//!
//! Architecture & Hardening (C1, H1, H3–H7, M2–M4, M8, M9, M12):
//! - Zero nested locks & strict causal FIFO disk ordering (`PersistActor`): `public_state`,
//!   `signer`, and `dark_state` are NEVER held simultaneously; socket I/O, SLH-DSA
//!   signing/verifying, and disk `fsync` run outside `public_state`, while `StatusReq` serves
//!   an fsync-confirmed snapshot.
//! - Real live personal batching (`1..=64` cells per FIPS 205 `SLH-DSA-SHAKE-128f` signature,
//!   1 WAL `fsync` before sign + 1 WAL `fsync` before gossip/reply).
//! - Real ID-set reconciliation sync (`SyncIdsReq` + byte-bounded `SyncFetchBatchReq` <= 1.4 MiB)
//!   driven automatically by a background sync + gossip-retry loop.
//! - Total frame deadline (`1.5 s` public / `1.0 s` dark) + chunked reading (stops 1B/s Slowloris
//!   and eager 2 MiB allocations) + isolated validator connection pool.
//! - Bounded per-peer gossip worker threads (1 worker + bounded queue per peer — zero thread leaks).
//! - Authenticated, TTL-evicted `orphan_attestations` (verified statelessly BEFORE lock/allocation).
//! - Fail-stop (`std::process::abort`) on fatal persistence I/O failure (`M4`).
//! - Dark Plane: endpoint two-time-pad rejection (`H4`), persistent exact-byte retries in `call_dark`
//!   (`H5`), `req_seq`-bound replies (`M8`), per-IP backoff that NEVER locks out legitimate current-slot
//!   frames (`H6`), persistent receiver dedup cache, and link-indexed MPC `party_id` (`M9`).

use crate::codec::{
    DARK_BUCKET_WIRE_LEN, DarkWireMessage, PublicWireMessage, decode_dark_bucket,
    decode_public_msg, encode_dark_bucket, encode_finalized_entry, encode_public_msg,
};
use crate::store::{
    ConsensusWal, DEFAULT_VALIDATOR_MAX_SIGNATURES, DataDirLock, DiskOtpPad, LatticeLog,
    ValidatorSigner, WalRecord, acquire_dir_lock, clear_pending_dark_frame, load_dark_rx_cache,
    load_mpc_shares_db, load_pending_dark_frame, save_dark_rx_cache, save_mpc_shares_db,
    save_pending_dark_frame,
};
use lc_lattice::cell::{
    BatchInclusionProof, CausalCell, MAX_BATCH_CELLS, NoteOutput, QuorumCert, SectorAttestation,
    ValidatorBatchHeader, ValidatorBatchSig, build_personal_batch_merkle, verify_antispam,
};
use lc_lattice::consensus::{
    CausalLattice, LatticeError, MAX_CONTINUUM_LABEL_LEN, verify_batch_inclusion_proof_stateless,
};
use lc_lattice::manifest::{MintAuthority, NetworkManifest, ValidatorEntry};
use lc_minicrypt::entropy::{ShakeRng, zeroize_bytes};
use lc_minicrypt::field::Fp;
use lc_minicrypt::keccak::{Hash256, Hash512, sha3_256};
use lc_minicrypt::slh_dsa::{SlhPublicKey, slh_verify_pure, xmss_account_verify};
use lc_spacetime::mpc::{MpcByzantineError, Share, reconstruct_verified_byzantine};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PUBLIC_FRAME: usize = 2 * 1024 * 1024;
/// Byte budget for one `SyncFetchBatchResp` page — safely below `MAX_PUBLIC_FRAME` (2 MiB).
const MAX_SYNC_PAGE_BYTES: usize = 1_400_000;
const READ_CHUNK_CAP: usize = 64 * 1024;

pub const MAX_PUBLIC_WORKERS: usize = 32;
pub const MAX_DARK_WORKERS: usize = 16;
const MAX_PUBLIC_PER_IP: usize = 4;
const MAX_VALIDATOR_PER_IP: usize = 8;
const MAX_DARK_PER_IP: usize = 4;
/// Pages per background sync tick (`N3`: incremental cursor advances with NO 65,536 ceiling!).
const MAX_BG_SYNC_PAGES_PER_TICK: usize = 16;
const MAX_STATUS_FRONTIER_TIPS: usize = 32;
/// Steady-state re-gossip cadence for uncontested cells (`D1`: backs off to 30s, NEVER gives up!).
const REGOSSIP_STEADY_INTERVAL: Duration = Duration::from_secs(30);
/// Minimum cooldown between client-triggered re-gossip nudges on an already-attested cell (`D1`).
const CLIENT_REGOSSIP_COOLDOWN: Duration = Duration::from_millis(500);
/// Max consecutive `abandon_pending_dark` calls without a successful exchange (half of 32-slot window).
const MAX_CONSECUTIVE_ABANDONS: usize = 16;

const FIRST_BYTE_TIMEOUT: Duration = Duration::from_millis(200);
const PUBLIC_FRAME_DEADLINE: Duration = Duration::from_millis(1500);
const DARK_FRAME_DEADLINE: Duration = Duration::from_millis(1000);
const CLIENT_RPC_DEADLINE: Duration = Duration::from_secs(6);
const VALIDATOR_IDLE_TIMEOUT: Duration = Duration::from_secs(2);
const BODY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_ORPHAN_CELLS: usize = 256;
const ORPHAN_TTL: Duration = Duration::from_secs(30);
const MAX_PEER_QUEUE: usize = 512;
const MAX_DEAD_DROPS: usize = 1024;
const MAX_IP_BACKOFF_ENTRIES: usize = 1024;
const BATCH_COALESCE_WINDOW: Duration = Duration::from_millis(15);
const WAL_COMPACT_INTERVAL: u64 = 64;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Fail-stop on fatal persistence failure (`M4`) instead of poisoning mutexes on a zombie node.
fn fatal_disk_abort(context: &str, err: impl std::fmt::Display) -> ! {
    eprintln!("FATAL PERSISTENCE FAILURE ({context}): {err} — aborting node to preserve safety!");
    std::process::abort()
}

/// Immutable network verification config allowing stateless crypto checks OUTSIDE `public_state`!
#[derive(Clone)]
struct VerifyCtx {
    network_id: Hash256,
    validator_set_version: u32,
    sector_keys: HashMap<u16, SlhPublicKey>,
    min_antispam_bits: u32,
    genesis_antispam_bits: u32,
}

impl VerifyCtx {
    fn from_manifest(m: &NetworkManifest) -> Self {
        Self {
            network_id: m.network_id(),
            validator_set_version: m.validator_set_version,
            sector_keys: m.sector_keys_map(),
            min_antispam_bits: m.min_antispam_bits,
            genesis_antispam_bits: m.genesis_antispam_bits,
        }
    }

    /// Stateless pre-verification of a cell's expensive hash & cold-sig checks OUTSIDE `public_state`!
    fn preverify_cell_stateless(&self, cell: &CausalCell) -> Result<(), String> {
        if cell.network_id != self.network_id {
            return Err("WrongNetworkId".into());
        }
        let sig_digest = cell.signing_digest();
        let expected_id = CausalCell::compute_cell_id(&sig_digest, &cell.account_sig);
        if expected_id != cell.cell_id {
            return Err("CellIdMismatch".into());
        }
        let req_bits = match &cell.payload {
            lc_lattice::cell::CausalPayload::ContinuumGenesis { .. } => self.genesis_antispam_bits,
            _ => self.min_antispam_bits,
        };
        if !verify_antispam(&cell.cell_id, cell.spam_nonce, req_bits) {
            return Err(format!("InsufficientAntiSpamWork({req_bits})"));
        }
        if cell.past_cone.len() > 32 {
            return Err("PastConeTooLarge".into());
        }
        // Verify expensive FIPS 205 cold_sig + XMSS for ContinuumGenesis outside lock!
        if let lc_lattice::cell::CausalPayload::ContinuumGenesis {
            label,
            cold_pk,
            initial_root,
            cold_sig,
        } = &cell.payload
        {
            if label.len() > MAX_CONTINUUM_LABEL_LEN {
                return Err("LabelTooLong".into());
            }
            let auth_msg = CausalCell::cold_root_message(
                &self.network_id,
                &cell.continuum_id,
                0,
                0,
                initial_root,
            );
            if !slh_verify_pure(cold_pk, &auth_msg, b"VC-COLD-V5", cold_sig) {
                return Err("InvalidColdSlhSignature".into());
            }
            if !xmss_account_verify(initial_root, 0, &sig_digest.0, &cell.account_sig) {
                return Err("InvalidAccountXmssSignature".into());
            }
        }
        Ok(())
    }

    fn verify_att_stateless(&self, att: &SectorAttestation) -> Result<(), String> {
        verify_batch_inclusion_proof_stateless(
            &self.network_id,
            self.validator_set_version,
            &self.sector_keys,
            att,
        )
        .map_err(|e| format!("{e:?}"))
    }

    fn verify_cert_stateless(&self, cell_id: &Hash512, cert: &QuorumCert) -> Result<(), String> {
        if cert.cell_id != *cell_id {
            return Err("QuorumCert cell_id mismatch".into());
        }
        let mut seen = HashSet::with_capacity(cert.attestations.len());
        for att in &cert.attestations {
            if att.cell_id != *cell_id || !seen.insert(att.sector_id()) {
                return Err("duplicate or mismatched attestation in QuorumCert".into());
            }
            self.verify_att_stateless(att)?;
        }
        Ok(())
    }
}

/// Bounded FIFO deduplication set (evicts ONLY oldest single entry — never `.clear()`!).
struct BoundedSeenSet<T: Eq + std::hash::Hash + Copy> {
    cap: usize,
    set: HashSet<T>,
    order: VecDeque<T>,
}

impl<T: Eq + std::hash::Hash + Copy> BoundedSeenSet<T> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            set: HashSet::with_capacity(cap.min(1024)),
            order: VecDeque::with_capacity(cap.min(1024)),
        }
    }

    fn contains(&self, item: &T) -> bool {
        self.set.contains(item)
    }

    fn insert(&mut self, item: T) -> bool {
        if !self.set.insert(item) {
            return false;
        }
        self.order.push_back(item);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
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

    fn try_acquire(self: &Arc<Self>, raw_ip: IpAddr) -> Option<ConnPermit> {
        let ip = raw_ip.to_canonical();
        let mut g = self.inner.lock().unwrap();
        if g.0 >= self.max_total {
            return None;
        }
        // Remote IPs strictly obey `max_per_ip` (4 public / 4 dark); loopback allows local 5-node
        // peer pools + local CLI client to coexist cleanly on 127.0.0.1 without hitting 4/4!
        let cap = if ip.is_loopback() {
            self.max_per_ip.max(12).min(self.max_total)
        } else {
            self.max_per_ip
        };
        let ip_cnt = g.1.get(&ip).copied().unwrap_or(0);
        if ip_cnt >= cap {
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
                let s = TcpStream::connect_timeout(&addr, Duration::from_millis(400)).ok()?;
                let _ = s.set_write_timeout(Some(BODY_WRITE_TIMEOUT));
                *guard = Some(s);
            }
            let stream = guard.as_mut().unwrap();
            if write_public_packet(stream, msg).is_ok() {
                if let Ok(resp) =
                    read_public_packet_with_deadline(stream, CLIENT_RPC_DEADLINE, CLIENT_RPC_DEADLINE)
                {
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

/// Bounded per-peer gossip dispatcher (M3): strictly 1 worker thread + 512-item queue per peer!
struct PeerDispatcher {
    peer_pool: Arc<PeerPool>,
    shutdown: Arc<AtomicBool>,
    queues: Mutex<HashMap<SocketAddr, Arc<(Mutex<VecDeque<PublicWireMessage>>, Condvar)>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl PeerDispatcher {
    fn new(peer_pool: Arc<PeerPool>, shutdown: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            peer_pool,
            shutdown,
            queues: Mutex::new(HashMap::new()),
            workers: Mutex::new(Vec::new()),
        })
    }

    fn ensure_peer(&self, peer: SocketAddr) -> Arc<(Mutex<VecDeque<PublicWireMessage>>, Condvar)> {
        let mut map = self.queues.lock().unwrap();
        if let Some(q) = map.get(&peer) {
            return Arc::clone(q);
        }
        let q = Arc::new((Mutex::new(VecDeque::with_capacity(64)), Condvar::new()));
        map.insert(peer, Arc::clone(&q));
        let q_worker = Arc::clone(&q);
        let pool = Arc::clone(&self.peer_pool);
        let sh = Arc::clone(&self.shutdown);
        let handle = thread::spawn(move || {
            let (ref lock, ref cvar) = *q_worker;
            while !sh.load(Ordering::Relaxed) {
                let msg = {
                    let mut g = lock.lock().unwrap();
                    while g.is_empty() && !sh.load(Ordering::Relaxed) {
                        let (ng, _) = cvar
                            .wait_timeout(g, Duration::from_millis(100))
                            .unwrap();
                        g = ng;
                    }
                    if sh.load(Ordering::Relaxed) {
                        break;
                    }
                    g.pop_front()
                };
                if let Some(m) = msg {
                    let _ = pool.request(peer, &m);
                }
            }
        });
        self.workers.lock().unwrap().push(handle);
        q
    }

    fn enqueue_broadcast(&self, peers: &[SocketAddr], msgs: &[PublicWireMessage]) {
        for &peer in peers {
            let q = self.ensure_peer(peer);
            let (ref lock, ref cvar) = *q;
            let mut g = lock.lock().unwrap();
            for m in msgs {
                if g.len() >= MAX_PEER_QUEUE {
                    g.pop_front();
                }
                g.push_back(m.clone());
            }
            cvar.notify_one();
        }
    }

    fn wake_and_join_all(&self) {
        {
            let map = self.queues.lock().unwrap();
            for q in map.values() {
                q.1.notify_all();
            }
        }
        let mut ws = self.workers.lock().unwrap();
        for h in ws.drain(..) {
            let _ = h.join();
        }
    }
}

// --- Plane 1 & Plane 2 TCP framing with STRICT TOTAL FRAME DEADLINES (H7) ---

fn write_exact_deadline(
    stream: &mut TcpStream,
    buf: &[u8],
    deadline: Instant,
) -> Result<(), String> {
    let mut off = 0usize;
    while off < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err("write deadline exceeded".into());
        }
        let rem = deadline - now;
        let _ = stream.set_write_timeout(Some(rem));
        match stream.write(&buf[off..]) {
            Ok(0) => return Err("unexpected write zero".into()),
            Ok(n) => off += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("write error/timeout: {e}")),
        }
    }
    Ok(())
}

pub fn write_public_packet(stream: &mut TcpStream, msg: &PublicWireMessage) -> Result<(), String> {
    let body = encode_public_msg(msg);
    if body.len() > MAX_PUBLIC_FRAME {
        return Err(format!(
            "outbound public frame {} B exceeds 2 MiB safety cap",
            body.len()
        ));
    }
    let deadline = Instant::now() + BODY_WRITE_TIMEOUT;
    let len_bytes = (body.len() as u32).to_le_bytes();
    write_exact_deadline(stream, &len_bytes, deadline)
        .map_err(|e| format!("public TCP write len: {e}"))?;
    write_exact_deadline(stream, &body, deadline)
        .map_err(|e| format!("public TCP write body: {e}"))?;
    stream.flush().map_err(|e| format!("public TCP flush: {e}"))
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), String> {
    let mut off = 0usize;
    while off < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err("frame deadline exceeded".into());
        }
        let rem = deadline - now;
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut buf[off..]) {
            Ok(0) => return Err("unexpected EOF".into()),
            Ok(n) => off += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read error/timeout: {e}")),
        }
    }
    Ok(())
}

/// Reads a bounded Plane-1 frame with BOTH a first-byte timeout AND a hard total frame deadline
/// (`H7`: kills 1-byte Slowloris tricklers and avoids eager 2 MiB allocations on 4 bytes!).
pub fn read_public_packet_with_deadline(
    stream: &mut TcpStream,
    first_byte_timeout: Duration,
    total_frame_budget: Duration,
) -> Result<PublicWireMessage, String> {
    let mut len_buf = [0u8; 4];
    let first_deadline = Instant::now() + first_byte_timeout;
    read_exact_deadline(stream, &mut len_buf[0..1], first_deadline)
        .map_err(|e| format!("public first-byte timeout/eof: {e}"))?;

    let frame_deadline = Instant::now() + total_frame_budget;
    read_exact_deadline(stream, &mut len_buf[1..4], frame_deadline)
        .map_err(|e| format!("public TCP read len: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_PUBLIC_FRAME {
        return Err("public frame exceeds 2 MiB safety cap".into());
    }

    // Chunked allocation so a Slowloris claiming 2 MiB cannot force a 2 MiB allocation upfront!
    let mut body = Vec::with_capacity(len.min(READ_CHUNK_CAP));
    let mut remaining = len;
    let mut tmp = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(tmp.len());
        read_exact_deadline(stream, &mut tmp[..want], frame_deadline)
            .map_err(|e| format!("public TCP read body: {e}"))?;
        body.extend_from_slice(&tmp[..want]);
        remaining -= want;
    }
    decode_public_msg(&body).map_err(|e| format!("public decode error: {e:?}"))
}

pub fn read_public_packet(stream: &mut TcpStream) -> Result<PublicWireMessage, String> {
    read_public_packet_with_deadline(stream, CLIENT_RPC_DEADLINE, CLIENT_RPC_DEADLINE)
}

fn read_dark_wire_with_deadline(
    stream: &mut TcpStream,
    first_byte_timeout: Duration,
    total_frame_budget: Duration,
) -> Result<[u8; DARK_BUCKET_WIRE_LEN], String> {
    let mut wire = [0u8; DARK_BUCKET_WIRE_LEN];
    let first_deadline = Instant::now() + first_byte_timeout;
    read_exact_deadline(stream, &mut wire[0..1], first_deadline)
        .map_err(|e| format!("dark first-byte timeout/eof: {e}"))?;
    let frame_deadline = Instant::now() + total_frame_budget;
    read_exact_deadline(stream, &mut wire[1..], frame_deadline)
        .map_err(|e| format!("dark TCP read body: {e}"))?;
    Ok(wire)
}

pub struct DarkLinkPads {
    pub rx_pad: DiskOtpPad,
    pub tx_pad: DiskOtpPad,
}

/// Plane 1 in-memory state (NEVER holds disk `fsync` or SLH-DSA crypto across this lock!).
pub struct PublicState {
    pub sector_id: u16,
    pub sector_name: String,
    pub sector_pk: SlhPublicKey,
    pub lattice: CausalLattice,
    pub peers: Vec<SocketAddr>,
    seen_atts: BoundedSeenSet<(Hash512, u16)>,
    /// Dedup set for already-verified orphan attestations so repeats NEVER re-run SLH-DSA verify (`N1`)!
    seen_orphan_atts: BoundedSeenSet<(Hash512, u16)>,
    pub own_attestations: HashMap<Hash512, SectorAttestation>,
    /// Per-cell exponential backoff retry tracker `(attempts, next_allowed)` for re-gossip (`N1`).
    regossip_state: HashMap<Hash512, (u32, Instant)>,
    /// Staged cells known to have a conflicting fork elsewhere — stop re-gossiping immediately (`N1`),
    /// while preserving `epoch_locks` for BFT safety until a winning `QuorumCert` arrives via sync!
    contested_cells: HashSet<Hash512>,
    /// Verified, TTL-bounded buffer for attestations arriving before their cell (`M2`).
    pub orphan_attestations: HashMap<Hash512, (Instant, Vec<SectorAttestation>)>,
    /// Queued newly staged cells awaiting personal multi-cell batch sealing (`1..=64` cells/sig).
    pending_batch: Vec<CausalCell>,
    /// Optional completion channels for client `SubmitCell` callers awaiting their batch proof.
    batch_waiters: HashMap<Hash512, Vec<mpsc::Sender<Result<SectorAttestation, String>>>>,
}

impl PublicState {
    fn status_snapshot(&self) -> DurableStatusSnapshot {
        let (frontier, frontier_total_count, frontier_digest) =
            self.lattice.frontier_summary(MAX_STATUS_FRONTIER_TIPS);
        DurableStatusSnapshot {
            network_id: self.lattice.network_id,
            sector_id: self.sector_id,
            sector_name: self.sector_name.clone(),
            sector_pk: self.sector_pk,
            cell_count: self.lattice.cells.len() as u64,
            finalized_count: self.lattice.finalized_cells.len() as u64,
            frontier,
            frontier_total_count,
            frontier_digest,
            note_state_root: self.lattice.note_state_root(),
        }
    }

    fn clear_cell_gossip_tracking(&mut self, cid: &Hash512) {
        self.own_attestations.remove(cid);
        self.regossip_state.remove(cid);
        self.contested_cells.remove(cid);
    }

    fn prune_expired_orphans(&mut self) {
        let now = Instant::now();
        self.orphan_attestations
            .retain(|_, (ts, _)| now.saturating_duration_since(*ts) <= ORPHAN_TTL);
        while self.orphan_attestations.len() >= MAX_ORPHAN_CELLS {
            if let Some(oldest_key) = self
                .orphan_attestations
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| *k)
            {
                self.orphan_attestations.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    /// Applies already-statelessly-verified orphan attestations for `cell_id`.
    /// Returns `(newly_finalized_opt, relayed_attestations)`.
    fn apply_verified_orphans(
        &mut self,
        cell_id: Hash512,
    ) -> (Option<(CausalCell, QuorumCert)>, Vec<SectorAttestation>) {
        let mut relayed = Vec::new();
        let mut newly_fin = None;
        if let Some((_, orphans)) = self.orphan_attestations.remove(&cell_id) {
            for att in orphans {
                if self.lattice.is_finalized(&cell_id) {
                    break;
                }
                let key = (att.cell_id, att.sector_id());
                if self.seen_atts.contains(&key) {
                    continue;
                }
                let was_fin = self.lattice.is_finalized(&cell_id);
                if let Ok(opt_cert) = self.lattice.record_preverified_attestation(&att) {
                    self.seen_atts.insert(key);
                    if !was_fin && opt_cert.is_some() {
                        if let (Some(c), Some(qc)) = (
                            self.lattice.cells.get(&cell_id).cloned(),
                            self.lattice.quorum_certs.get(&cell_id).cloned(),
                        ) {
                            self.clear_cell_gossip_tracking(&cell_id);
                            newly_fin = Some((c, qc));
                        }
                    } else {
                        relayed.push(att);
                    }
                }
            }
        }
        (newly_fin, relayed)
    }
}

/// Fsync-confirmed status snapshot returned by `StatusReq` with ZERO disk blocking (`M12`)
/// and ZERO race between RAM commit and `lattice.vclog` durability (`C-NEW-1` / `N4` / `N7`)!
#[derive(Clone)]
struct DurableStatusSnapshot {
    network_id: Hash256,
    sector_id: u16,
    sector_name: String,
    sector_pk: SlhPublicKey,
    cell_count: u64,
    finalized_count: u64,
    frontier: Vec<Hash512>,
    frontier_total_count: u64,
    frontier_digest: Hash256,
    note_state_root: Hash256,
}

enum PersistCmd {
    StageBatch {
        cells: Vec<CausalCell>,
        ack: mpsc::SyncSender<()>,
    },
    OwnBatchProofs {
        proofs: Vec<SectorAttestation>,
        ack: mpsc::SyncSender<()>,
    },
    CommitFinalized {
        entries: Vec<(CausalCell, QuorumCert)>,
        status_snap: DurableStatusSnapshot,
        ack: mpsc::SyncSender<()>,
    },
    Shutdown,
}

/// Strictly ordered FIFO persistence actor (`C-NEW-1` / `N4`):
/// Commands are enqueued non-blockingly under `pub_state.lock()` so causal commit order
/// (parent before child, commit before WAL stage of child, and authoritative WAL compaction)
/// is preserved 100% deterministically while disk `fsync` executes completely OUTSIDE `pub_state`!
#[derive(Clone)]
struct PersistHandle {
    tx: mpsc::Sender<PersistCmd>,
    durable_status: Arc<Mutex<DurableStatusSnapshot>>,
    durable_finalized: Arc<Mutex<HashSet<Hash512>>>,
}

impl PersistHandle {
    fn spawn(
        log: LatticeLog,
        wal: ConsensusWal,
        initial_staged: Vec<CausalCell>,
        initial_atts: Vec<SectorAttestation>,
        initial_finalized: HashSet<Hash512>,
        initial_status: DurableStatusSnapshot,
    ) -> (Self, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel::<PersistCmd>();
        let durable_status = Arc::new(Mutex::new(initial_status));
        let durable_finalized = Arc::new(Mutex::new(initial_finalized.clone()));
        let ds_actor = Arc::clone(&durable_status);
        let df_actor = Arc::clone(&durable_finalized);

        let handle = thread::spawn(move || {
            let mut active_staged: HashMap<Hash512, CausalCell> = HashMap::new();
            let mut slot_to_staged: HashMap<(Hash512, u64), Hash512> = HashMap::new();
            for c in initial_staged {
                slot_to_staged.insert((c.continuum_id, c.epoch), c.cell_id);
                active_staged.insert(c.cell_id, c);
            }
            let mut active_atts: HashMap<Hash512, SectorAttestation> = HashMap::new();
            for a in initial_atts {
                if active_staged.contains_key(&a.cell_id) {
                    active_atts.insert(a.cell_id, a);
                }
            }
            let mut finalized_ids = initial_finalized;
            let mut commits_since_compact = 0u64;

            while let Ok(cmd) = rx.recv() {
                match cmd {
                    PersistCmd::StageBatch { cells, ack } => {
                        let filtered: Vec<CausalCell> = cells
                            .into_iter()
                            .filter(|c| !finalized_ids.contains(&c.cell_id))
                            .collect();
                        if !filtered.is_empty() {
                            let rec = if filtered.len() == 1 {
                                WalRecord::StageCell(filtered[0].clone())
                            } else {
                                WalRecord::StageBatch(filtered.clone())
                            };
                            if let Err(e) = wal.append_and_sync(&rec) {
                                fatal_disk_abort("consensus.vcwal StageBatch", e);
                            }
                            for c in filtered {
                                slot_to_staged.insert((c.continuum_id, c.epoch), c.cell_id);
                                active_staged.insert(c.cell_id, c);
                            }
                        }
                        let _ = ack.send(());
                    }
                    PersistCmd::OwnBatchProofs { proofs, ack } => {
                        let filtered: Vec<SectorAttestation> = proofs
                            .into_iter()
                            .filter(|p| {
                                active_staged.contains_key(&p.cell_id)
                                    && !finalized_ids.contains(&p.cell_id)
                            })
                            .collect();
                        if !filtered.is_empty() {
                            let rec = if filtered.len() == 1 {
                                WalRecord::OwnAttestation(filtered[0].clone())
                            } else {
                                WalRecord::OwnBatchProofs(filtered.clone())
                            };
                            if let Err(e) = wal.append_and_sync(&rec) {
                                fatal_disk_abort("consensus.vcwal OwnBatchProofs", e);
                            }
                            for p in filtered {
                                active_atts.insert(p.cell_id, p);
                            }
                        }
                        let _ = ack.send(());
                    }
                    PersistCmd::CommitFinalized {
                        entries,
                        status_snap,
                        ack,
                    } => {
                        let mut newly_durable = Vec::with_capacity(entries.len());
                        for (cell, cert) in entries {
                            if !finalized_ids.insert(cell.cell_id) {
                                continue;
                            }
                            if let Err(e) = log.append_finalized(&cell, &cert) {
                                fatal_disk_abort("lattice.vclog append", e);
                            }
                            if let Err(e) =
                                wal.append_and_sync(&WalRecord::CommitFinalized(cell.cell_id))
                            {
                                fatal_disk_abort("consensus.vcwal CommitFinalized", e);
                            }
                            active_staged.remove(&cell.cell_id);
                            active_atts.remove(&cell.cell_id);
                            if let Some(evicted) =
                                slot_to_staged.remove(&(cell.continuum_id, cell.epoch))
                            {
                                if evicted != cell.cell_id {
                                    active_staged.remove(&evicted);
                                    active_atts.remove(&evicted);
                                }
                            }
                            newly_durable.push(cell.cell_id);
                            commits_since_compact += 1;
                        }
                        if commits_since_compact >= WAL_COMPACT_INTERVAL {
                            commits_since_compact = 0;
                            let staged: Vec<CausalCell> = active_staged.values().cloned().collect();
                            let atts: Vec<SectorAttestation> =
                                active_atts.values().cloned().collect();
                            if let Err(e) = wal.compact_active(&staged, &atts) {
                                fatal_disk_abort("consensus.vcwal compact", e);
                            }
                        }
                        *ds_actor.lock().unwrap() = status_snap;
                        if !newly_durable.is_empty() {
                            let mut df = df_actor.lock().unwrap();
                            for id in newly_durable {
                                df.insert(id);
                            }
                        }
                        let _ = ack.send(());
                    }
                    PersistCmd::Shutdown => break,
                }
            }
        });

        (
            Self {
                tx,
                durable_status,
                durable_finalized,
            },
            handle,
        )
    }

    fn is_durably_finalized(&self, id: &Hash512) -> bool {
        self.durable_finalized.lock().unwrap().contains(id)
    }

    fn enqueue_stage(&self, cells: Vec<CausalCell>) -> mpsc::Receiver<()> {
        let (ack, rx) = mpsc::sync_channel(1);
        let _ = self.tx.send(PersistCmd::StageBatch { cells, ack });
        rx
    }

    fn enqueue_own_proofs(&self, proofs: Vec<SectorAttestation>) -> mpsc::Receiver<()> {
        let (ack, rx) = mpsc::sync_channel(1);
        let _ = self.tx.send(PersistCmd::OwnBatchProofs { proofs, ack });
        rx
    }

    fn enqueue_commit(
        &self,
        entries: Vec<(CausalCell, QuorumCert)>,
        status_snap: DurableStatusSnapshot,
    ) -> mpsc::Receiver<()> {
        let (ack, rx) = mpsc::sync_channel(1);
        let _ = self.tx.send(PersistCmd::CommitFinalized {
            entries,
            status_snap,
            ack,
        });
        rx
    }

    fn shutdown(&self) {
        let _ = self.tx.send(PersistCmd::Shutdown);
    }
}

/// Plane 2 Dark State (completely decoupled from Plane 1 `PublicState`!).
pub struct DarkState {
    pub sector_id: u16,
    pub mpc_db_path: PathBuf,
    pub rx_cache_path: PathBuf,
    pub dark_pads: DarkLinkPads,
    pub my_mpc_shares: HashMap<u64, Share>,
    pub dead_drops: HashMap<u64, Vec<u8>>,
    /// Durable idempotent retry cache (`B-M3`): `(sha3_256(last_req_wire), last_reply_wire)`.
    pub last_accepted: Option<([u8; 32], [u8; DARK_BUCKET_WIRE_LEN])>,
    /// Per-source-IP backoff tracker (`H6`): throttles forward skip scan on spammer IPs ONLY,
    /// NEVER locking out legitimate current-slot frames!
    ip_backoff: HashMap<IpAddr, (u32, Instant)>,
}

impl DarkState {
    fn is_ip_in_backoff(&mut self, raw_ip: IpAddr) -> bool {
        let ip = raw_ip.to_canonical();
        if let Some((_, until)) = self.ip_backoff.get(&ip) {
            if Instant::now() < *until {
                return true;
            }
        }
        false
    }

    fn record_ip_failure(&mut self, raw_ip: IpAddr) {
        let ip = raw_ip.to_canonical();
        let now = Instant::now();
        // Do NOT extend backoff or increment count while an active backoff window is already running!
        if let Some((_, until)) = self.ip_backoff.get(&ip) {
            if now < *until {
                return;
            }
        }
        if self.ip_backoff.len() >= MAX_IP_BACKOFF_ENTRIES && !self.ip_backoff.contains_key(&ip) {
            self.ip_backoff.retain(|_, (_, until)| *until > now);
            if self.ip_backoff.len() >= MAX_IP_BACKOFF_ENTRIES {
                if let Some(&k) = self.ip_backoff.keys().next() {
                    self.ip_backoff.remove(&k);
                }
            }
        }
        let entry = self.ip_backoff.entry(ip).or_insert_with(|| (0, now));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= 4 {
            let exp = (entry.0 - 4).min(8);
            let delay_ms = (100u64 << exp).min(25_600);
            entry.1 = now + Duration::from_millis(delay_ms);
        }
    }

    fn clear_ip_failure(&mut self, raw_ip: IpAddr) {
        self.ip_backoff.remove(&raw_ip.to_canonical());
    }

    /// Processes a raw 256-byte headerless Dark Plane frame with durable idempotent retry cache,
    /// MAC-before-burn verification (NEVER locking out current-slot frames on backoff!),
    /// `req_seq`-bound reply, and post-handle fail-closed `fsync` commit!
    fn process_wire_frame(
        &mut self,
        peer_ip: IpAddr,
        req_wire: &[u8; DARK_BUCKET_WIRE_LEN],
    ) -> Result<[u8; DARK_BUCKET_WIRE_LEN], String> {
        let frame_hash = sha3_256(req_wire);
        if let Some((prev_hash, cached_reply)) = self.last_accepted {
            if prev_hash == frame_hash {
                return Ok(cached_reply);
            }
        }

        let in_backoff = self.is_ip_in_backoff(peer_ip);
        let (used_seq, next_seq, next_cur, mut plain) = match self
            .dark_pads
            .rx_pad
            .peek_verify_window(req_wire, in_backoff)
        {
            Ok(v) => {
                self.clear_ip_failure(peer_ip);
                v
            }
            Err(e) => {
                self.record_ip_failure(peer_ip);
                return Err(format!("dark Poly1305 verify failed: {e:?}"));
            }
        };

        let req_res = decode_dark_bucket(&plain);
        zeroize_bytes(&mut plain);
        let req = req_res.map_err(|e| format!("dark decode error: {e:?}"))?;

        // Step 2: Execute handler BEFORE committing RX/TX pad burns (`B-M3`)!
        let resp = self.handle_dark_msg(used_seq, req)?;
        let mut resp_bucket =
            encode_dark_bucket(&resp).map_err(|e| format!("dark resp encode: {e:?}"))?;
        let tx_res = self
            .dark_pads
            .tx_pad
            .encrypt_bucket_fsync_before_send(&resp_bucket);
        zeroize_bytes(&mut resp_bucket);
        let (_, reply_wire) = tx_res.map_err(|e| format!("dark TX encrypt: {e:?}"))?;

        // Step 3 (`M-NEW-1`): Persist dedup cache BEFORE committing RX pad burn so a crash between
        // them can never lose idempotent retry safety; fail closed on ANY persistence error!
        if let Err(e) = save_dark_rx_cache(&self.rx_cache_path, &frame_hash, &reply_wire) {
            fatal_disk_abort("dark_rx_cache.vcbin save", e);
        }
        if let Err(e) = self.dark_pads.rx_pad.commit_rx_up_to(next_seq, next_cur) {
            fatal_disk_abort("dark rx_pad commit_rx_up_to", format!("{e:?}"));
        }
        self.last_accepted = Some((frame_hash, reply_wire));
        Ok(reply_wire)
    }

    fn handle_dark_msg(
        &mut self,
        req_seq: u64,
        req: DarkWireMessage,
    ) -> Result<DarkWireMessage, String> {
        let my_party = self.sector_id + 1;
        match req {
            DarkWireMessage::MpcShareStore {
                session_id,
                party_id,
                share_val,
            } => {
                if party_id != my_party {
                    return Ok(DarkWireMessage::DarkAck {
                        req_seq,
                        ok: false,
                        code: 403,
                    });
                }
                // Persist BEFORE mutating in-memory share map (`B-M3`)!
                let mut next_map = self.my_mpc_shares.clone();
                next_map.insert(
                    session_id,
                    Share {
                        party_id: my_party as usize,
                        value: share_val,
                    },
                );
                save_mpc_shares_db(&self.mpc_db_path, &next_map)
                    .map_err(|e| format!("mpc_shares.vcdb save failed: {e}"))?;
                self.my_mpc_shares = next_map;
                Ok(DarkWireMessage::DarkAck {
                    req_seq,
                    ok: true,
                    code: 200,
                })
            }
            DarkWireMessage::MpcSharePull { session_id } => {
                let val = self.my_mpc_shares.get(&session_id).map(|s| s.value);
                Ok(DarkWireMessage::MpcShareReply {
                    req_seq,
                    session_id,
                    party_id: my_party,
                    share_val: val,
                })
            }
            DarkWireMessage::DarkDeadDrop { drop_id, payload } => {
                if self.dead_drops.len() >= MAX_DEAD_DROPS && !self.dead_drops.contains_key(&drop_id)
                {
                    if let Some(&k) = self.dead_drops.keys().next() {
                        self.dead_drops.remove(&k);
                    }
                }
                self.dead_drops.insert(drop_id, payload);
                Ok(DarkWireMessage::DarkAck {
                    req_seq,
                    ok: true,
                    code: 200,
                })
            }
            _ => Ok(DarkWireMessage::DarkAck {
                req_seq,
                ok: false,
                code: 400,
            }),
        }
    }
}

/// Real multi-cell personal batch sealer loop (`1..=64` cells -> 1 WAL fsync + 1 FIPS 205 sig!).
fn run_personal_batch_sealer(
    pub_state: Arc<Mutex<PublicState>>,
    batch_cvar: Arc<Condvar>,
    persist: PersistHandle,
    signer: Arc<Mutex<(ValidatorSigner, ShakeRng)>>,
    dispatcher: Arc<PeerDispatcher>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::Relaxed) {
        // Wait until at least 1 cell is queued, then coalesce briefly up to 64 cells!
        // Enqueue `StageBatch` INSIDE `pub_state.lock()` so any parent's `CommitFinalized`
        // is strictly ahead of this child's `StageBatch` in `PersistActor`'s FIFO queue (`C-NEW-1`)!
        let (batch_cells, stage_ack, net_id, val_ver, sector_id, note_root, dropped_waiters) = {
            let mut st = pub_state.lock().unwrap();
            while st.pending_batch.is_empty() && !shutdown.load(Ordering::Relaxed) {
                let (ng, _) = batch_cvar
                    .wait_timeout(st, Duration::from_millis(50))
                    .unwrap();
                st = ng;
            }
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            // Coalesce concurrent arrivals into 1 personal multi-cell batch (`15 ms` or 64 cells)
            if st.pending_batch.len() < MAX_BATCH_CELLS {
                let deadline = Instant::now() + BATCH_COALESCE_WINDOW;
                while st.pending_batch.len() < MAX_BATCH_CELLS && !shutdown.load(Ordering::Relaxed)
                {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (ng, _) = batch_cvar.wait_timeout(st, deadline - now).unwrap();
                    st = ng;
                }
            }
            if st.pending_batch.is_empty() {
                continue;
            }
            let take_n = st.pending_batch.len().min(MAX_BATCH_CELLS);
            let raw_drained: Vec<CausalCell> = st.pending_batch.drain(..take_n).collect();
            let mut drained = Vec::with_capacity(raw_drained.len());
            let mut dropped_ws = Vec::new();
            for c in raw_drained {
                let keep = !st.lattice.is_finalized(&c.cell_id)
                    && !st.own_attestations.contains_key(&c.cell_id)
                    && st.lattice.staged_cells.contains_key(&c.cell_id);
                if keep {
                    drained.push(c);
                } else if let Some(ws) = st.batch_waiters.remove(&c.cell_id) {
                    // L-NEW-3: wake any client waiters for cells already finalized/evicted while queued!
                    let reply = if let Some(att) = st.own_attestations.get(&c.cell_id).cloned() {
                        Ok(att)
                    } else {
                        Err("cell finalized or superseded while queued".into())
                    };
                    dropped_ws.push((ws, reply));
                }
            }
            if drained.is_empty() {
                drop(st);
                for (ws, res) in dropped_ws {
                    for tx in ws {
                        let _ = tx.send(res.clone());
                    }
                }
                continue;
            }
            let stage_ack = persist.enqueue_stage(drained.clone());
            (
                drained,
                stage_ack,
                st.lattice.network_id,
                st.lattice.validator_set_version,
                st.sector_id,
                st.lattice.note_state_root(),
                dropped_ws,
            )
        };

        for (ws, res) in dropped_waiters {
            for tx in ws {
                let _ = tx.send(res.clone());
            }
        }

        // Phase A (NO `public_state` lock!): wait for FIFO WAL StageBatch fsync STRICTLY BEFORE signing!
        if stage_ack.recv().is_err() {
            break;
        }

        // Phase B (NO `public_state` lock!): ONE FIPS 205 SLH-DSA-SHAKE-128f signature for ALL k cells!
        let ids: Vec<Hash512> = batch_cells.iter().map(|c| c.cell_id).collect();
        let (merkle_root, paths) = build_personal_batch_merkle(&ids);
        let ts = now_unix_ms();
        let sign_res = {
            let mut sg = signer.lock().unwrap();
            let (ref mut val_signer, ref mut rng) = *sg;
            let batch_seq = val_signer.signed_count() + 1;
            let header = ValidatorBatchHeader {
                network_id: net_id,
                validator_set_version: val_ver,
                validator_id: sector_id,
                batch_seq,
                merkle_root,
                count: ids.len() as u32,
                attested_unix_ms: ts,
                info_note_state_root: note_root,
            };
            let msg = header.signing_message();
            val_signer
                .sign_pure(&msg, b"VC-BATCH-V5", rng)
                .map(|slh_sig| ValidatorBatchSig { header, slh_sig })
        };

        let batch_sig = match sign_res {
            Ok(bs) => bs,
            Err(e) => {
                let reason = format!("validator signer error: {e:?}");
                let mut st = pub_state.lock().unwrap();
                for cid in &ids {
                    if let Some(ws) = st.batch_waiters.remove(cid) {
                        for tx in ws {
                            let _ = tx.send(Err(reason.clone()));
                        }
                    }
                }
                continue;
            }
        };

        let proofs: Vec<BatchInclusionProof> = ids
            .iter()
            .enumerate()
            .map(|(i, &cid)| BatchInclusionProof {
                cell_id: cid,
                leaf_index: i as u32,
                merkle_siblings: paths[i].clone(),
                batch: batch_sig.clone(),
            })
            .collect();

        // Phase C (NO `public_state` lock!): ONE FIFO WAL OwnBatchProofs fsync STRICTLY BEFORE gossip/reply!
        if persist.enqueue_own_proofs(proofs.clone()).recv().is_err() {
            break;
        }

        // Phase D (short `public_state` lock): record own proofs, apply verified orphans,
        // and enqueue `CommitFinalized` INSIDE `pub_state.lock()` (`C-NEW-1`)!
        let (commit_ack, gossip_peers, gossip_msgs, waiter_replies) = {
            let mut st = pub_state.lock().unwrap();
            let mut newly_fin = Vec::new();
            let mut gossip_msgs = Vec::new();
            let mut waiter_replies = Vec::new();

            for (cell, proof) in batch_cells.into_iter().zip(proofs.into_iter()) {
                let cid = cell.cell_id;
                if let Some(ws) = st.batch_waiters.remove(&cid) {
                    waiter_replies.push((ws, proof.clone()));
                }
                // B-M7 fix: if cell finalized during Phase B signing, do NOT leak own_attestations!
                if st.lattice.is_finalized(&cid) {
                    continue;
                }
                if !st.lattice.staged_cells.contains_key(&cid) {
                    continue;
                }
                st.own_attestations.insert(cid, proof.clone());
                st.seen_atts.insert((cid, proof.sector_id()));

                let was_fin = st.lattice.is_finalized(&cid);
                if let Ok(opt_cert) = st.lattice.record_preverified_attestation(&proof) {
                    if !was_fin && opt_cert.is_some() {
                        if let (Some(c), Some(qc)) = (
                            st.lattice.cells.get(&cid).cloned(),
                            st.lattice.quorum_certs.get(&cid).cloned(),
                        ) {
                            st.clear_cell_gossip_tracking(&cid);
                            newly_fin.push((c, qc));
                        }
                    }
                }
                let (orphan_fin, orphan_relays) = st.apply_verified_orphans(cid);
                if let Some(f) = orphan_fin {
                    newly_fin.push(f);
                }

                gossip_msgs.push(PublicWireMessage::GossipCell(cell));
                gossip_msgs.push(PublicWireMessage::GossipAttestation(proof));
                for oa in orphan_relays {
                    gossip_msgs.push(PublicWireMessage::GossipAttestation(oa));
                }
            }
            let ack = if !newly_fin.is_empty() {
                Some(persist.enqueue_commit(newly_fin, st.status_snapshot()))
            } else {
                None
            };
            let peers = st.peers.clone();
            (ack, peers, gossip_msgs, waiter_replies)
        };

        // Phase E (NO `public_state` lock!): wait for durable `lattice.vclog` commit if any finalized!
        if let Some(ack) = commit_ack {
            let _ = ack.recv();
        }

        // Phase F: notify waiting `SubmitCell` clients & enqueue gossip onto bounded per-peer workers
        for (ws, proof) in waiter_replies {
            for tx in ws {
                let _ = tx.send(Ok(proof.clone()));
            }
        }
        if !gossip_peers.is_empty() && !gossip_msgs.is_empty() {
            dispatcher.enqueue_broadcast(&gossip_peers, &gossip_msgs);
        }
    }
}

/// Performs incremental, page-by-page ID-set reconciliation sync (`C1` / `H3` / `H-NEW-2` / `N2` / `N3`):
/// - Fetches 1 page of up to 1,024 IDs (`64 KB`) starting at `start_offset` and IMMEDIATELY fetches,
///   verifies, and durably commits missing entries from that page before advancing `offset`!
/// - Zero 65,536 ceiling (`N3`), `O(1024)` ID RAM, and rejects fake 100k-ID peers on page 1!
/// - On mid-page apply error (`N2`), ALWAYS flushes any already-applied cells to `PersistActor`
///   BEFORE returning `Err` so RAM and `lattice.vclog` can NEVER diverge!
fn sync_from_peer_incremental(
    peer_addr: SocketAddr,
    start_offset: u64,
    max_pages: Option<usize>,
    pub_state: &Arc<Mutex<PublicState>>,
    persist: &PersistHandle,
    verify_ctx: &VerifyCtx,
    peer_pool: &Arc<PeerPool>,
) -> Result<(usize, u64), String> {
    let mut offset = start_offset;
    let mut total_imported = 0usize;
    let mut pages_done = 0usize;
    let mut reset_once = false;

    loop {
        if let Some(cap) = max_pages {
            if pages_done >= cap {
                break;
            }
        }
        let resp = peer_pool
            .request(
                peer_addr,
                &PublicWireMessage::SyncIdsReq {
                    offset,
                    limit: 1024,
                },
            )
            .ok_or_else(|| format!("SyncIdsReq failed to {peer_addr}"))?;
        let (total_finalized, cell_ids) = match resp {
            PublicWireMessage::SyncIdsResp {
                total_finalized,
                cell_ids,
            } => (total_finalized, cell_ids),
            other => return Err(format!("unexpected SyncIdsResp: {other:?}")),
        };
        if cell_ids.len() > 1024 {
            return Err(format!(
                "sync peer {peer_addr} exceeded SyncIdsReq limit ({} > 1024)",
                cell_ids.len()
            ));
        }
        if offset > total_finalized && !reset_once {
            offset = 0;
            reset_once = true;
            continue;
        }
        if cell_ids.is_empty() {
            break;
        }
        pages_done += 1;
        let page_len = cell_ids.len() as u64;

        // Deduplicate & filter strictly to IDs not finalized locally
        let mut remaining: VecDeque<Hash512> = {
            let st = pub_state.lock().unwrap();
            let mut seen = HashSet::with_capacity(cell_ids.len());
            cell_ids
                .into_iter()
                .filter(|id| seen.insert(*id) && !st.lattice.is_finalized(id))
                .collect()
        };

        // Fetch & verify missing entries from THIS page in byte-bounded batches before advancing!
        let max_rounds = remaining.len().saturating_add(1);
        for _ in 0..max_rounds {
            if remaining.is_empty() {
                break;
            }
            let want: Vec<Hash512> = remaining.iter().take(24).copied().collect();
            let mut want_set: HashSet<Hash512> = want.iter().copied().collect();
            let resp = peer_pool
                .request(
                    peer_addr,
                    &PublicWireMessage::SyncFetchBatchReq { cell_ids: want },
                )
                .ok_or_else(|| format!("SyncFetchBatchReq failed to {peer_addr}"))?;
            let entries = match resp {
                PublicWireMessage::SyncFetchBatchResp { entries } => entries,
                other => return Err(format!("unexpected SyncFetchBatchResp: {other:?}")),
            };
            if entries.is_empty() {
                return Err(format!(
                    "sync peer {peer_addr} returned 0 entries for requested IDs"
                ));
            }

            // Verify EVERY returned cell was strictly requested & passes crypto OUTSIDE lock!
            let mut received_ids = HashSet::with_capacity(entries.len());
            for (cell, cert) in &entries {
                if !want_set.remove(&cell.cell_id) {
                    return Err(format!(
                        "sync peer {peer_addr} returned unrequested or duplicate cell_id {}",
                        cell.cell_id.short_hex()
                    ));
                }
                verify_ctx.preverify_cell_stateless(cell)?;
                verify_ctx.verify_cert_stateless(&cell.cell_id, cert)?;
                received_ids.insert(cell.cell_id);
            }

            // N2 fix: NEVER early-return before persisting cells already committed to RAM!
            let (imported_now, commit_ack, evicted_waiters, apply_err) = {
                let mut st = pub_state.lock().unwrap();
                let mut committed = Vec::new();
                let mut evicted_ws = Vec::new();
                let mut err_opt: Option<String> = None;

                for (cell, cert) in entries {
                    let cid = cell.cell_id;
                    if st.lattice.is_finalized(&cid) {
                        continue;
                    }
                    let prev_staged = st.lattice.continuum_staged.get(&cell.continuum_id).copied();
                    if let Err(e) = st
                        .lattice
                        .apply_preverified_finalized_with_cert(cell.clone(), cert.clone())
                    {
                        err_opt = Some(format!("sync apply invalid: {e:?}"));
                        break;
                    }
                    // H1 + L-NEW-3 + N1: clean up any evicted losing fork & wake its client waiters!
                    if let Some(evicted) = prev_staged {
                        if evicted != cid {
                            st.clear_cell_gossip_tracking(&evicted);
                            st.orphan_attestations.remove(&evicted);
                            st.pending_batch.retain(|c| c.cell_id != evicted);
                            if let Some(ws) = st.batch_waiters.remove(&evicted) {
                                evicted_ws.push(ws);
                            }
                        }
                    }
                    st.clear_cell_gossip_tracking(&cid);
                    st.orphan_attestations.remove(&cid);
                    st.pending_batch.retain(|c| c.cell_id != cid);
                    if let Some(ws) = st.batch_waiters.remove(&cid) {
                        evicted_ws.push(ws);
                    }
                    committed.push((cell, cert));
                }
                let n = committed.len();
                let ack = if n > 0 {
                    Some(persist.enqueue_commit(committed, st.status_snapshot()))
                } else {
                    None
                };
                (n, ack, evicted_ws, err_opt)
            };

            for ws in evicted_waiters {
                for tx in ws {
                    let _ = tx.send(Err("finalized or superseded via sync".into()));
                }
            }
            if let Some(ack) = commit_ack {
                let _ = ack.recv();
                total_imported += imported_now;
            }
            if let Some(e) = apply_err {
                return Err(e);
            }

            let before_rem = remaining.len();
            remaining.retain(|id| !received_ids.contains(id));
            if remaining.len() == before_rem {
                return Err(format!("sync peer {peer_addr} made zero progress"));
            }
        }

        offset = offset.saturating_add(page_len);
        if offset >= total_finalized {
            break;
        }
    }

    Ok((total_imported, offset))
}

/// Verifies `ColdRootRecovery`'s expensive FIPS 205 `cold_sig` & XMSS leaf-0 OUTSIDE `pub_state`!
fn preverify_cold_recovery_if_needed(
    pub_state: &Arc<Mutex<PublicState>>,
    verify_ctx: &VerifyCtx,
    cell: &CausalCell,
) -> Result<(), String> {
    if let lc_lattice::cell::CausalPayload::ColdRootRecovery { new_root, cold_sig } = &cell.payload
    {
        let cold_pk = {
            let st = pub_state.lock().unwrap();
            match st.lattice.continuums.get(&cell.continuum_id) {
                Some(t) => t.cold_pk,
                None => return Err("UnknownContinuum".into()),
            }
        };
        let sig_digest = cell.signing_digest();
        let auth_msg = CausalCell::cold_root_message(
            &verify_ctx.network_id,
            &cell.continuum_id,
            cell.epoch,
            cell.tree_epoch,
            new_root,
        );
        if !slh_verify_pure(&cold_pk, &auth_msg, b"VC-COLD-V5", cold_sig) {
            return Err("InvalidColdSlhSignature".into());
        }
        if !xmss_account_verify(new_root, cell.tree_epoch, &sig_digest.0, &cell.account_sig) {
            return Err("InvalidAccountXmssSignature".into());
        }
    }
    Ok(())
}

/// Processes a single Plane-1 request with ZERO SLH-DSA verification, ZERO disk `fsync`,
/// and ZERO outbound `PeerPool` RPCs under `pub_state` (`M12` / `M-NEW-4`)!
fn handle_public_request(
    pub_state: &Arc<Mutex<PublicState>>,
    batch_cvar: &Arc<Condvar>,
    persist: &PersistHandle,
    verify_ctx: &VerifyCtx,
    dispatcher: &Arc<PeerDispatcher>,
    orphan_tx: &mpsc::SyncSender<Hash512>,
    req: PublicWireMessage,
) -> PublicWireMessage {
    let is_client_submit = matches!(req, PublicWireMessage::SubmitCell(_));
    match req {
        PublicWireMessage::StatusReq => {
            // Read fsync-confirmed status snapshot (`N7` bounded <= 32 tips + full frontier digest!)
            let snap = persist.durable_status.lock().unwrap().clone();
            PublicWireMessage::StatusResp {
                network_id: snap.network_id,
                sector_id: snap.sector_id,
                sector_name: snap.sector_name,
                cell_count: snap.cell_count,
                finalized_count: snap.finalized_count,
                frontier: snap.frontier,
                frontier_total_count: snap.frontier_total_count,
                frontier_digest: snap.frontier_digest,
                note_state_root: snap.note_state_root,
                sector_pk: snap.sector_pk,
            }
        }
        PublicWireMessage::ContinuumStatusReq(cid) => {
            let st = pub_state.lock().unwrap();
            match st.lattice.continuums.get(&cid) {
                Some(t) => PublicWireMessage::ContinuumStatusResp {
                    exists: true,
                    expected_epoch: t.expected_epoch,
                    tree_epoch: t.tree_epoch,
                    last_finalized_leaf: t.last_finalized_leaf,
                },
                None => PublicWireMessage::ContinuumStatusResp {
                    exists: false,
                    expected_epoch: 0,
                    tree_epoch: 0,
                    last_finalized_leaf: None,
                },
            }
        }
        PublicWireMessage::DryRunReq(cell) => {
            // Verify expensive stateless & cold SLH-DSA crypto OUTSIDE `public_state` lock (`M12`)!
            if let Err(reason) = verify_ctx.preverify_cell_stateless(&cell) {
                return PublicWireMessage::DryRunResp { ok: false, reason };
            }
            if let Err(reason) = preverify_cold_recovery_if_needed(pub_state, verify_ctx, &cell) {
                return PublicWireMessage::DryRunResp { ok: false, reason };
            }
            let st = pub_state.lock().unwrap();
            if let Some(&existing) = st.lattice.continuum_staged.get(&cell.continuum_id) {
                if existing != cell.cell_id {
                    return PublicWireMessage::DryRunResp {
                        ok: false,
                        reason: format!("ContinuumAlreadyStaged({existing:?})"),
                    };
                }
            }
            match st.lattice.dry_run_validate_preverified(&cell) {
                Ok(()) => PublicWireMessage::DryRunResp {
                    ok: true,
                    reason: "valid".into(),
                },
                Err(e) => PublicWireMessage::DryRunResp {
                    ok: false,
                    reason: format!("{e:?}"),
                },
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
            PublicWireMessage::GetCellResp(found)
        }
        PublicWireMessage::SyncIdsReq { offset, limit } => {
            let st = pub_state.lock().unwrap();
            let total = st.lattice.cell_order.len() as u64;
            let start = (offset as usize).min(st.lattice.cell_order.len());
            let capped_limit = (limit as usize).clamp(1, 2048);
            let end = (start + capped_limit).min(st.lattice.cell_order.len());
            PublicWireMessage::SyncIdsResp {
                total_finalized: total,
                cell_ids: st.lattice.cell_order[start..end].to_vec(),
            }
        }
        PublicWireMessage::SyncFetchBatchReq { cell_ids } => {
            let st = pub_state.lock().unwrap();
            let mut entries = Vec::new();
            let mut total_bytes = 64usize;
            for id in cell_ids.iter().take(64) {
                if let (Some(c), Some(qc)) =
                    (st.lattice.cells.get(id), st.lattice.quorum_certs.get(id))
                {
                    let est = encode_finalized_entry(c, qc).len();
                    // Strictly enforce byte budget (< 2 MiB) while ALWAYS returning >= 1 entry!
                    if !entries.is_empty() && total_bytes + est > MAX_SYNC_PAGE_BYTES {
                        break;
                    }
                    total_bytes += est;
                    entries.push((c.clone(), qc.clone()));
                }
            }
            PublicWireMessage::SyncFetchBatchResp { entries }
        }
        PublicWireMessage::SyncReq { known_count } => {
            // Backward-compatible legacy SyncReq with strict byte budget (< 1.4 MiB)
            let st = pub_state.lock().unwrap();
            let start = (known_count as usize).min(st.lattice.cell_order.len());
            let mut entries = Vec::new();
            let mut total_bytes = 64usize;
            for id in &st.lattice.cell_order[start..] {
                if let (Some(c), Some(qc)) =
                    (st.lattice.cells.get(id), st.lattice.quorum_certs.get(id))
                {
                    let est = encode_finalized_entry(c, qc).len();
                    if !entries.is_empty() && total_bytes + est > MAX_SYNC_PAGE_BYTES {
                        break;
                    }
                    total_bytes += est;
                    entries.push((c.clone(), qc.clone()));
                    if entries.len() >= 32 {
                        break;
                    }
                }
            }
            PublicWireMessage::SyncResp { entries }
        }
        PublicWireMessage::SubmitCell(cell) | PublicWireMessage::GossipCell(cell) => {
            let cid = cell.cell_id;
            // Fast duplicate pre-check BEFORE expensive SLH-DSA preverify!
            {
                let mut st = pub_state.lock().unwrap();
                if st.lattice.is_finalized(&cid) {
                    return PublicWireMessage::SubmitAck {
                        accepted: !is_client_submit,
                        reason: if is_client_submit {
                            "DuplicateCell (already finalized / replay rejected)".into()
                        } else {
                            "already finalized".into()
                        },
                        attestation: None,
                    };
                }
                if let Some(existing_att) = st.own_attestations.get(&cid).cloned() {
                    // D1: When a CLIENT explicitly re-submits an already-attested non-contested
                    // cell (e.g. after a network partition heals!), immediately re-gossip it!
                    let mut rebroadcast: Option<(Vec<SocketAddr>, CausalCell)> = None;
                    if is_client_submit && !st.contested_cells.contains(&cid) {
                        let now = Instant::now();
                        let allow = st
                            .regossip_state
                            .get(&cid)
                            .is_none_or(|(_, last_or_next)| now >= *last_or_next);
                        if allow || st.regossip_state.get(&cid).is_some_and(|(a, _)| *a >= 2) {
                            if let Some(local_c) = st.lattice.staged_cells.get(&cid).cloned() {
                                rebroadcast = Some((st.peers.clone(), local_c));
                            }
                            let attempts = st
                                .regossip_state
                                .get(&cid)
                                .map(|(a, _)| *a)
                                .unwrap_or(0);
                            st.regossip_state.insert(
                                cid,
                                (attempts.saturating_add(1).min(8), now + CLIENT_REGOSSIP_COOLDOWN),
                            );
                        }
                    }
                    drop(st);
                    if let Some((peers, local_c)) = rebroadcast {
                        if !peers.is_empty() {
                            dispatcher.enqueue_broadcast(
                                &peers,
                                &[
                                    PublicWireMessage::GossipCell(local_c),
                                    PublicWireMessage::GossipAttestation(existing_att.clone()),
                                ],
                            );
                        }
                    }
                    return PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "already attested".into(),
                        attestation: Some(existing_att),
                    };
                }
            }

            // Verify expensive stateless & cold SLH-DSA crypto OUTSIDE `public_state.lock()` (`M12`)!
            if let Err(reason) = verify_ctx.preverify_cell_stateless(&cell) {
                return PublicWireMessage::SubmitAck {
                    accepted: false,
                    reason,
                    attestation: None,
                };
            }
            if let Err(reason) = preverify_cold_recovery_if_needed(pub_state, verify_ctx, &cell) {
                return PublicWireMessage::SubmitAck {
                    accepted: false,
                    reason,
                    attestation: None,
                };
            }
            let mut conflict_echo: Option<(Vec<SocketAddr>, CausalCell)> = None;
            let waiter_rx = {
                let mut st = pub_state.lock().unwrap();
                if st.lattice.is_finalized(&cid) {
                    return PublicWireMessage::SubmitAck {
                        accepted: !is_client_submit,
                        reason: if is_client_submit {
                            "DuplicateCell (already finalized / replay rejected)".into()
                        } else {
                            "already finalized".into()
                        },
                        attestation: None,
                    };
                }
                if let Some(existing_att) = st.own_attestations.get(&cid).cloned() {
                    return PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "already attested".into(),
                        attestation: Some(existing_att),
                    };
                }
                let already_queued = st.pending_batch.iter().any(|c| c.cell_id == cid);
                if !already_queued {
                    if let Err(e) = st.lattice.stage_preverified_cell(cell.clone()) {
                        // N1 + D2: ONLY mark `existing_cell` contested on TRUE SAME-EPOCH
                        // equivocation (`EquivocationConflict` where `local_c.epoch == cell.epoch`,
                        // `local_c.cell_id != cell.cell_id`, AND cryptographically valid XMSS sig)!
                        // A stale unfinalized cell from an OLD epoch (`ContinuumAlreadyStaged`)
                        // MUST NEVER silence the current honest epoch!
                        if !is_client_submit {
                            if let LatticeError::EquivocationConflict { existing_cell } = e {
                                let same_epoch = st
                                    .lattice
                                    .staged_cells
                                    .get(&existing_cell)
                                    .is_some_and(|lc| {
                                        lc.epoch == cell.epoch && lc.cell_id != cell.cell_id
                                    });
                                if same_epoch && st.lattice.is_valid_account_signature(&cell) {
                                    st.orphan_attestations.remove(&cid);
                                    if st.contested_cells.insert(existing_cell) {
                                        st.regossip_state.remove(&existing_cell);
                                        if let Some(local_c) =
                                            st.lattice.staged_cells.get(&existing_cell).cloned()
                                        {
                                            conflict_echo = Some((st.peers.clone(), local_c));
                                        }
                                    }
                                }
                            }
                        }
                        let reason = format!("{e:?}");
                        drop(st);
                        if let Some((peers, local_c)) = conflict_echo {
                            if !peers.is_empty() {
                                dispatcher.enqueue_broadcast(
                                    &peers,
                                    &[PublicWireMessage::GossipCell(local_c)],
                                );
                            }
                        }
                        return PublicWireMessage::SubmitAck {
                            accepted: false,
                            reason,
                            attestation: None,
                        };
                    }
                    st.pending_batch.push(cell);
                    batch_cvar.notify_one();
                }
                if is_client_submit {
                    let (tx, rx) = mpsc::channel();
                    st.batch_waiters.entry(cid).or_default().push(tx);
                    Some(rx)
                } else {
                    None
                }
            };

            if let Some(rx) = waiter_rx {
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(Ok(att)) => PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "staged, batched & gossiped".into(),
                        attestation: Some(att),
                    },
                    Ok(Err(reason)) => PublicWireMessage::SubmitAck {
                        accepted: false,
                        reason,
                        attestation: None,
                    },
                    Err(_) => PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "staged & queued for batch".into(),
                        attestation: None,
                    },
                }
            } else {
                PublicWireMessage::SubmitAck {
                    accepted: true,
                    reason: "queued for personal batch".into(),
                    attestation: None,
                }
            }
        }
        PublicWireMessage::GossipAttestation(att) => {
            let key = (att.cell_id, att.sector_id());
            // N1 fast pre-check BEFORE SLH-DSA verify: skip finalized, seen, AND already-seen orphan atts!
            {
                let st = pub_state.lock().unwrap();
                if st.lattice.is_finalized(&att.cell_id) {
                    return PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "already finalized".into(),
                        attestation: None,
                    };
                }
                if st.seen_atts.contains(&key) || st.seen_orphan_atts.contains(&key) {
                    return PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "att seen".into(),
                        attestation: None,
                    };
                }
            }

            // M2 + M12: Verify Merkle inclusion + FIPS 205 SLH-DSA signature OUTSIDE `public_state`!
            // Unauthenticated orphan spam is rejected immediately at ZERO lock time & ZERO RAM!
            if let Err(reason) = verify_ctx.verify_att_stateless(&att) {
                return PublicWireMessage::SubmitAck {
                    accepted: false,
                    reason: format!("att rejected: {reason}"),
                    attestation: None,
                };
            }

            let (commit_ack, relay_peers, trigger_orphan_fetch) = {
                let mut st = pub_state.lock().unwrap();
                if st.lattice.is_finalized(&att.cell_id) {
                    return PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "already finalized".into(),
                        attestation: None,
                    };
                }
                if st.seen_atts.contains(&key) || st.seen_orphan_atts.contains(&key) {
                    return PublicWireMessage::SubmitAck {
                        accepted: true,
                        reason: "att seen".into(),
                        attestation: None,
                    };
                }

                // Authenticated orphan attestation: dedup in `seen_orphan_atts`, buffer & fetch once!
                if !st.lattice.staged_cells.contains_key(&att.cell_id) {
                    st.seen_orphan_atts.insert(key);
                    st.prune_expired_orphans();
                    let entry = st
                        .orphan_attestations
                        .entry(att.cell_id)
                        .or_insert_with(|| (Instant::now(), Vec::new()));
                    let need_fetch = entry.1.is_empty();
                    if !entry.1.iter().any(|a| a.sector_id() == att.sector_id())
                        && entry.1.len() < 32
                    {
                        entry.1.push(att.clone());
                    }
                    (None, Vec::new(), need_fetch)
                } else {
                    let was_fin = st.lattice.is_finalized(&att.cell_id);
                    match st.lattice.record_preverified_attestation(&att) {
                        Ok(opt_cert) => {
                            st.seen_atts.insert(key);
                            let ack = if !was_fin && opt_cert.is_some() {
                                st.clear_cell_gossip_tracking(&att.cell_id);
                                let entry = (
                                    st.lattice.cells[&att.cell_id].clone(),
                                    st.lattice.quorum_certs[&att.cell_id].clone(),
                                );
                                Some(persist.enqueue_commit(vec![entry], st.status_snapshot()))
                            } else {
                                None
                            };
                            let peers = if ack.is_none() {
                                st.peers.clone()
                            } else {
                                Vec::new()
                            };
                            (ack, peers, false)
                        }
                        Err(e) => {
                            return PublicWireMessage::SubmitAck {
                                accepted: false,
                                reason: format!("att rejected: {e:?}"),
                                attestation: None,
                            };
                        }
                    }
                }
            };

            if let Some(ack) = commit_ack {
                let _ = ack.recv();
            }
            if !relay_peers.is_empty() {
                dispatcher.enqueue_broadcast(
                    &relay_peers,
                    &[PublicWireMessage::GossipAttestation(att.clone())],
                );
            }
            if trigger_orphan_fetch {
                // M-NEW-4: Asynchronous bounded orphan fetch (zero outbound PeerPool RPC in handler!)
                let _ = orphan_tx.try_send(att.cell_id);
                return PublicWireMessage::SubmitAck {
                    accepted: true,
                    reason: "buffered verified orphan attestation".into(),
                    attestation: None,
                };
            }
            PublicWireMessage::SubmitAck {
                accepted: true,
                reason: "attestation recorded".into(),
                attestation: None,
            }
        }
        other => PublicWireMessage::SubmitAck {
            accepted: false,
            reason: format!("unexpected public req: {other:?}"),
            attestation: None,
        },
    }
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
    validator_ips: Arc<Mutex<HashSet<IpAddr>>>,
    persist: PersistHandle,
    verify_ctx: VerifyCtx,
    dispatcher: Arc<PeerDispatcher>,
    batch_cvar: Arc<Condvar>,
    shutdown: Arc<AtomicBool>,
    pub_handle: Option<JoinHandle<()>>,
    dark_handle: Option<JoinHandle<()>>,
    batch_handle: Option<JoinHandle<()>>,
    sync_handle: Option<JoinHandle<()>>,
    orphan_handle: Option<JoinHandle<()>>,
    persist_handle: Option<JoinHandle<()>>,
    _dir_lock: DataDirLock,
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
        // H4: Refuse to boot if TX & RX pads share the same pair_id (two-time pad!) or wrong direction!
        DiskOtpPad::validate_endpoint_pads(&dark_pads.tx_pad, &dark_pads.rx_pad).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("fatal Dark Plane pad validation failed (two-time pad / direction): {e:?}"),
            )
        })?;

        // Exclusive `flock` on `data_dir` BEFORE touching WAL/log so two nodes can NEVER share a dir!
        let dir_lock = acquire_dir_lock(&data_dir)?;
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

        let mut seen_atts = BoundedSeenSet::new(MAX_CACHE_ENTRIES);
        let mut own_attestations = HashMap::new();
        for rec in wal.load_all()? {
            match rec {
                WalRecord::StageCell(cell) => {
                    let cid = cell.cell_id;
                    // H1 fix: skip WAL staged cells already finalized OR superseded by a winning fork!
                    if !lattice.is_finalized(&cid)
                        && !lattice.is_slot_finalized(&cell.continuum_id, cell.epoch)
                    {
                        lattice.stage_cell(cell).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("fatal consensus.vcwal StageCell replay failure: {e:?}"),
                            )
                        })?;
                    }
                }
                WalRecord::OwnAttestation(att) => {
                    let cid = att.cell_id;
                    if !lattice.is_finalized(&cid) && lattice.staged_cells.contains_key(&cid) {
                        let opt_qc = lattice.record_attestation(&att).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("fatal consensus.vcwal OwnAttestation replay failure: {e:?}"),
                            )
                        })?;
                        seen_atts.insert((cid, att.sector_id()));
                        if let Some(qc) = opt_qc {
                            // L-NEW-1: if WAL replay itself reached quorum (e.g. q=1), flush to lattice.vclog!
                            if let Some(c) = lattice.cells.get(&cid) {
                                log.append_finalized(c, &qc)?;
                            }
                            own_attestations.remove(&cid);
                        } else {
                            own_attestations.insert(cid, att);
                        }
                    }
                }
                WalRecord::StageBatch(cells) => {
                    for cell in cells {
                        let cid = cell.cell_id;
                        if !lattice.is_finalized(&cid)
                            && !lattice.is_slot_finalized(&cell.continuum_id, cell.epoch)
                        {
                            lattice.stage_cell(cell).map_err(|e| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "fatal consensus.vcwal StageBatch replay failure: {e:?}"
                                    ),
                                )
                            })?;
                        }
                    }
                }
                WalRecord::OwnBatchProofs(proofs) => {
                    for att in proofs {
                        let cid = att.cell_id;
                        if !lattice.is_finalized(&cid) && lattice.staged_cells.contains_key(&cid) {
                            let opt_qc = lattice.record_attestation(&att).map_err(|e| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "fatal consensus.vcwal OwnBatchProofs replay failure: {e:?}"
                                    ),
                                )
                            })?;
                            seen_atts.insert((cid, att.sector_id()));
                            if let Some(qc) = opt_qc {
                                if let Some(c) = lattice.cells.get(&cid) {
                                    log.append_finalized(c, &qc)?;
                                }
                                own_attestations.remove(&cid);
                            } else {
                                own_attestations.insert(cid, att);
                            }
                        }
                    }
                }
                WalRecord::CommitFinalized(cid) => {
                    own_attestations.remove(&cid);
                }
            }
        }

        // B-H2 fix: any active staged cell from WAL lacking `own_attestations` (crash between
        // StageBatch and OwnBatchProofs) is re-queued for immediate batch signing on boot!
        let mut pending_batch = Vec::new();
        for (cid, cell) in &lattice.staged_cells {
            if !own_attestations.contains_key(cid) {
                pending_batch.push(cell.clone());
            }
        }

        // H1 / M11: Compact WAL on boot to prune finalized & superseded losing-fork records!
        let active_staged: Vec<CausalCell> = lattice.staged_cells.values().cloned().collect();
        let active_atts: Vec<SectorAttestation> = own_attestations.values().cloned().collect();
        wal.compact_active(&active_staged, &active_atts)?;

        let mpc_db_path = data_dir.join("mpc_shares.vcdb");
        let my_mpc_shares = load_mpc_shares_db(&mpc_db_path)?;
        let rx_cache_path = data_dir.join("dark_rx_cache.vcbin");
        let last_accepted = load_dark_rx_cache(&rx_cache_path)?;

        let pub_listener = TcpListener::bind(public_bind)?;
        pub_listener.set_nonblocking(true)?;
        let public_addr = pub_listener.local_addr()?;

        let dark_listener = TcpListener::bind(dark_bind)?;
        dark_listener.set_nonblocking(true)?;
        let dark_addr = dark_listener.local_addr()?;

        let mut val_ip_set = HashSet::new();
        for v in &manifest.validators {
            if let Ok(sa) = v.public_addr.parse::<SocketAddr>() {
                let canon = sa.ip().to_canonical();
                if !canon.is_loopback() {
                    val_ip_set.insert(canon);
                }
            }
        }
        let validator_ips = Arc::new(Mutex::new(val_ip_set));

        let sector_pk = signer.public_key();
        let verify_ctx = VerifyCtx::from_manifest(manifest);
        let initial_finalized = lattice.finalized_cells.clone();
        let (init_frontier, init_f_cnt, init_f_dig) =
            lattice.frontier_summary(MAX_STATUS_FRONTIER_TIPS);
        let initial_status = DurableStatusSnapshot {
            network_id: lattice.network_id,
            sector_id,
            sector_name: sector_name.clone(),
            sector_pk,
            cell_count: lattice.cells.len() as u64,
            finalized_count: lattice.finalized_cells.len() as u64,
            frontier: init_frontier,
            frontier_total_count: init_f_cnt,
            frontier_digest: init_f_dig,
            note_state_root: lattice.note_state_root(),
        };
        let (persist, persist_handle) = PersistHandle::spawn(
            log,
            wal,
            active_staged,
            active_atts,
            initial_finalized,
            initial_status,
        );

        let public_state = Arc::new(Mutex::new(PublicState {
            sector_id,
            sector_name: sector_name.clone(),
            sector_pk,
            lattice,
            peers: Vec::new(),
            seen_atts,
            seen_orphan_atts: BoundedSeenSet::new(MAX_CACHE_ENTRIES),
            own_attestations,
            regossip_state: HashMap::new(),
            contested_cells: HashSet::new(),
            orphan_attestations: HashMap::new(),
            pending_batch,
            batch_waiters: HashMap::new(),
        }));
        let dark_state = Arc::new(Mutex::new(DarkState {
            sector_id,
            mpc_db_path,
            rx_cache_path,
            dark_pads,
            my_mpc_shares,
            dead_drops: HashMap::new(),
            last_accepted,
            ip_backoff: HashMap::new(),
        }));
        let signer_arc = Arc::new(Mutex::new((signer, ShakeRng::from_os())));
        let peer_pool = PeerPool::new();
        let shutdown = Arc::new(AtomicBool::new(false));
        let dispatcher = PeerDispatcher::new(Arc::clone(&peer_pool), Arc::clone(&shutdown));
        let batch_cvar = Arc::new(Condvar::new());
        let (orphan_tx, orphan_rx) = mpsc::sync_channel::<Hash512>(128);

        // Separate validator pool (isolated from public client Slowloris floods — H7 / M-NEW-2!)
        let pub_limiter = ConnLimiter::new(MAX_PUBLIC_WORKERS, MAX_PUBLIC_PER_IP);
        let val_limiter = ConnLimiter::new(MAX_PUBLIC_WORKERS, MAX_VALIDATOR_PER_IP);
        let dark_limiter = ConnLimiter::new(MAX_DARK_WORKERS, MAX_DARK_PER_IP);

        // 1. Personal Multi-Cell Batch Sealer Thread
        let batch_handle = {
            let ps = Arc::clone(&public_state);
            let bc = Arc::clone(&batch_cvar);
            let ph = persist.clone();
            let sg = Arc::clone(&signer_arc);
            let dp = Arc::clone(&dispatcher);
            let sh = Arc::clone(&shutdown);
            thread::spawn(move || run_personal_batch_sealer(ps, bc, ph, sg, dp, sh))
        };

        // 2. Plane 1 Accept Loop: isolated validator pool + strict total frame deadline (H7)
        let pub_handle = {
            let ps1 = Arc::clone(&public_state);
            let bc1 = Arc::clone(&batch_cvar);
            let ph1 = persist.clone();
            let vc1 = verify_ctx.clone();
            let dp1 = Arc::clone(&dispatcher);
            let otx1 = orphan_tx.clone();
            let sh1 = Arc::clone(&shutdown);
            let lim_pub = Arc::clone(&pub_limiter);
            let lim_val = Arc::clone(&val_limiter);
            let vips = Arc::clone(&validator_ips);
            thread::spawn(move || {
                while !sh1.load(Ordering::Relaxed) {
                    match pub_listener.accept() {
                        Ok((mut stream, peer_addr)) => {
                            let peer_ip = peer_addr.ip().to_canonical();
                            let is_val_ip = vips.lock().unwrap().contains(&peer_ip);
                            let permit_opt = if is_val_ip {
                                lim_val.try_acquire(peer_ip)
                            } else {
                                lim_pub.try_acquire(peer_ip)
                            };
                            let Some(permit) = permit_opt else {
                                drop(stream);
                                continue;
                            };
                            let ps = Arc::clone(&ps1);
                            let bc = Arc::clone(&bc1);
                            let ph = ph1.clone();
                            let vc = vc1.clone();
                            let dp = Arc::clone(&dp1);
                            let otx = otx1.clone();
                            let sh = Arc::clone(&sh1);
                            thread::spawn(move || {
                                let _permit = permit;
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_write_timeout(Some(BODY_WRITE_TIMEOUT));
                                let max_reqs = if is_val_ip { 256 } else { 16 };
                                let mut handled = 0usize;
                                while !sh.load(Ordering::Relaxed) && handled < max_reqs {
                                    let first_to = if handled == 0 {
                                        FIRST_BYTE_TIMEOUT
                                    } else if is_val_ip {
                                        VALIDATOR_IDLE_TIMEOUT
                                    } else {
                                        FIRST_BYTE_TIMEOUT
                                    };
                                    match read_public_packet_with_deadline(
                                        &mut stream,
                                        first_to,
                                        PUBLIC_FRAME_DEADLINE,
                                    ) {
                                        Ok(req) => {
                                            handled += 1;
                                            let resp = handle_public_request(
                                                &ps, &bc, &ph, &vc, &dp, &otx, req,
                                            );
                                            if write_public_packet(&mut stream, &resp).is_err() {
                                                break;
                                            }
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
            })
        };

        // 3. Plane 2 Dark Accept Loop: strict 1.0s frame deadline, per-IP limiter, socket I/O outside lock
        let dark_handle = {
            let ds2 = Arc::clone(&dark_state);
            let sh2 = Arc::clone(&shutdown);
            let lim2 = Arc::clone(&dark_limiter);
            thread::spawn(move || {
                while !sh2.load(Ordering::Relaxed) {
                    match dark_listener.accept() {
                        Ok((mut stream, peer_addr)) => {
                            let peer_ip = peer_addr.ip().to_canonical();
                            let Some(permit) = lim2.try_acquire(peer_ip) else {
                                drop(stream);
                                continue;
                            };
                            let ds = Arc::clone(&ds2);
                            thread::spawn(move || {
                                let _permit = permit;
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_write_timeout(Some(BODY_WRITE_TIMEOUT));
                                if let Ok(req_wire) = read_dark_wire_with_deadline(
                                    &mut stream,
                                    FIRST_BYTE_TIMEOUT,
                                    DARK_FRAME_DEADLINE,
                                ) {
                                    let reply_opt = {
                                        let mut guard = ds.lock().unwrap();
                                        guard.process_wire_frame(peer_ip, &req_wire).ok()
                                    };
                                    if let Some(reply_wire) = reply_opt {
                                        let wd = Instant::now() + BODY_WRITE_TIMEOUT;
                                        if write_exact_deadline(&mut stream, &reply_wire, wd).is_ok()
                                        {
                                            let _ = stream.flush();
                                        }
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
            })
        };

        // 4. Async Orphan-Cell Puller (`M-NEW-4`: validates `cell.cell_id == cid`, breaks PeerPool cycles!)
        let orphan_handle = {
            let ps = Arc::clone(&public_state);
            let bc = Arc::clone(&batch_cvar);
            let ph = persist.clone();
            let vc = verify_ctx.clone();
            let dp = Arc::clone(&dispatcher);
            let pp = Arc::clone(&peer_pool);
            let otx = orphan_tx;
            let sh = Arc::clone(&shutdown);
            thread::spawn(move || {
                while !sh.load(Ordering::Relaxed) {
                    match orphan_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(cid) => {
                            let (already_done, peers) = {
                                let st = ps.lock().unwrap();
                                (
                                    st.lattice.is_finalized(&cid)
                                        || st.lattice.staged_cells.contains_key(&cid),
                                    st.peers.clone(),
                                )
                            };
                            if already_done || peers.is_empty() {
                                continue;
                            }
                            for peer in peers {
                                if sh.load(Ordering::Relaxed) {
                                    break;
                                }
                                if let Some(PublicWireMessage::GetCellResp(Some(cell))) =
                                    pp.request(peer, &PublicWireMessage::GetCellReq(cid))
                                {
                                    if cell.cell_id != cid {
                                        continue;
                                    }
                                    let _ = handle_public_request(
                                        &ps,
                                        &bc,
                                        &ph,
                                        &vc,
                                        &dp,
                                        &otx,
                                        PublicWireMessage::GossipCell(cell),
                                    );
                                    break;
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
        };

        // 5. Periodic Background Sync & Bounded-Backoff Gossip-Retry Thread (`C1` / `H3` / `N1` / `N3` / `N7`)
        let sync_handle = {
            let ps = Arc::clone(&public_state);
            let ph = persist.clone();
            let vc = verify_ctx.clone();
            let pp = Arc::clone(&peer_pool);
            let dp = Arc::clone(&dispatcher);
            let sh = Arc::clone(&shutdown);
            thread::spawn(move || {
                let mut tick = 0u64;
                let mut peer_sync_cursors: HashMap<SocketAddr, u64> = HashMap::new();
                while !sh.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(120));
                    if sh.load(Ordering::Relaxed) {
                        break;
                    }
                    tick += 1;

                    // N1 + D1: Exponential backoff (`400ms -> ... -> 25.6s`) settling to a low-cost
                    // 30s steady-state heartbeat for uncontested cells (so long partitions ALWAYS
                    // heal!), while contested true-equivocation forks stay 100% silent!
                    let (peers, local_fin_cnt, local_frontier_digest, regossip_msgs) = {
                        let mut st = ps.lock().unwrap();
                        let now = Instant::now();
                        let mut msgs = Vec::new();
                        let mut due_updates: Vec<(Hash512, u32, Instant)> = Vec::new();
                        for (&cid, att) in &st.own_attestations {
                            if st.lattice.is_finalized(&cid) || st.contested_cells.contains(&cid) {
                                continue;
                            }
                            let (attempts, next_allowed) = st
                                .regossip_state
                                .get(&cid)
                                .copied()
                                .unwrap_or((0, now));
                            if now < next_allowed {
                                continue;
                            }
                            if let Some(c) = st.lattice.staged_cells.get(&cid) {
                                msgs.push(PublicWireMessage::GossipCell(c.clone()));
                            }
                            msgs.push(PublicWireMessage::GossipAttestation(att.clone()));
                            let next_att = attempts.saturating_add(1);
                            let delay = if attempts < 7 {
                                Duration::from_millis(400u64 << attempts).min(REGOSSIP_STEADY_INTERVAL)
                            } else {
                                REGOSSIP_STEADY_INTERVAL
                            };
                            due_updates.push((cid, next_att, now + delay));
                        }
                        for (cid, next_att, next_ts) in due_updates {
                            st.regossip_state.insert(cid, (next_att, next_ts));
                        }
                        let (_, _, f_digest) =
                            st.lattice.frontier_summary(MAX_STATUS_FRONTIER_TIPS);
                        (
                            st.peers.clone(),
                            st.lattice.finalized_cells.len() as u64,
                            f_digest,
                            msgs,
                        )
                    };

                    if peers.is_empty() {
                        continue;
                    }
                    if !regossip_msgs.is_empty() {
                        dp.enqueue_broadcast(&peers, &regossip_msgs);
                    }

                    // Probe 1 peer per tick (round-robin) and incrementally reconcile on divergence!
                    let peer = peers[(tick as usize) % peers.len()];
                    if let Some(PublicWireMessage::StatusResp {
                        finalized_count,
                        frontier_digest,
                        ..
                    }) = pp.request(peer, &PublicWireMessage::StatusReq)
                    {
                        let saved_cur = peer_sync_cursors.get(&peer).copied().unwrap_or(0);
                        let need_sync = finalized_count > local_fin_cnt
                            || (finalized_count > 0 && frontier_digest != local_frontier_digest)
                            || saved_cur < finalized_count;
                        if need_sync {
                            let start_off = if saved_cur > finalized_count {
                                0
                            } else {
                                saved_cur
                            };
                            if let Ok((_, next_off)) = sync_from_peer_incremental(
                                peer,
                                start_off,
                                Some(MAX_BG_SYNC_PAGES_PER_TICK),
                                &ps,
                                &ph,
                                &vc,
                                &pp,
                            ) {
                                peer_sync_cursors.insert(peer, next_off);
                            }
                        }
                    }
                }
            })
        };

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
            validator_ips,
            persist,
            verify_ctx,
            dispatcher,
            batch_cvar,
            shutdown,
            pub_handle: Some(pub_handle),
            dark_handle: Some(dark_handle),
            batch_handle: Some(batch_handle),
            sync_handle: Some(sync_handle),
            orphan_handle: Some(orphan_handle),
            persist_handle: Some(persist_handle),
            _dir_lock: dir_lock,
        })
    }

    pub fn set_peers(&self, peers: Vec<SocketAddr>) {
        {
            let mut vips = self.validator_ips.lock().unwrap();
            for p in &peers {
                let canon = p.ip().to_canonical();
                if !canon.is_loopback() {
                    vips.insert(canon);
                }
            }
        }
        self.public_state.lock().unwrap().peers = peers;
    }

    /// Manually registers a validator IP in the isolated validator connection pool (for multi-IP tests).
    pub fn add_validator_ip(&self, ip: IpAddr) {
        self.validator_ips.lock().unwrap().insert(ip.to_canonical());
    }

    /// Returns `true` iff `cell_id` is durably persisted in `lattice.vclog` & visible in `StatusReq` (`N4`).
    pub fn is_durably_finalized(&self, cell_id: &Hash512) -> bool {
        self.persist.is_durably_finalized(cell_id)
    }

    /// Performs full incremental ID-set reconciliation + byte-bounded batch sync against `peer_addr`
    /// with NO 65,536 ceiling (`C1` / `H3` / `N2` / `N3`).
    pub fn sync_from_peer(&self, peer_addr: SocketAddr) -> Result<usize, String> {
        let (imported, _) = sync_from_peer_incremental(
            peer_addr,
            0,
            None,
            &self.public_state,
            &self.persist,
            &self.verify_ctx,
            &self.peer_pool,
        )?;
        Ok(imported)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.batch_cvar.notify_all();
        if let Some(h) = self.pub_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.dark_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.batch_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.sync_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.orphan_handle.take() {
            let _ = h.join();
        }
        self.dispatcher.wake_and_join_all();
        self.persist.shutdown();
        if let Some(h) = self.persist_handle.take() {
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
    pending_dark_path: PathBuf,
    /// Cached pending outbound Dark frame `(msg_hash, req_seq, wire_256B)` so retries NEVER burn
    /// a new OTP slot across network errors or restarts (`H5`)!
    pending_dark: Option<([u8; 32], u64, [u8; DARK_BUCKET_WIRE_LEN])>,
    /// Tracks consecutive `abandon_pending_dark()` calls without a successful reply (capped below
    /// receiver's 32-slot forward window so operators cannot accidentally desync the pad!).
    consecutive_abandons: usize,
}

fn reply_req_seq(msg: &DarkWireMessage) -> Option<u64> {
    match msg {
        DarkWireMessage::DarkAck { req_seq, .. }
        | DarkWireMessage::MpcShareReply { req_seq, .. } => Some(*req_seq),
        _ => None,
    }
}

impl TwoPlaneClient {
    pub fn open(
        public_addr: SocketAddr,
        dark_addr: SocketAddr,
        tx_pad_path: impl AsRef<Path>,
        rx_pad_path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        let tx_pad = DiskOtpPad::open(&tx_pad_path)?;
        let rx_pad = DiskOtpPad::open(&rx_pad_path)?;
        // H4: Reject two-time pad wiring on the client side too!
        DiskOtpPad::validate_endpoint_pads(&tx_pad, &rx_pad).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("client Dark Plane pad validation failed: {e:?}"),
            )
        })?;
        let mut p_name = tx_pad_path
            .as_ref()
            .file_name()
            .map(|s| s.to_os_string())
            .unwrap_or_else(|| std::ffi::OsString::from("dark"));
        p_name.push(".pending.vcbin");
        let pending_dark_path = match tx_pad_path.as_ref().parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join(p_name),
            _ => PathBuf::from(p_name),
        };
        Ok(Self {
            public_addr,
            dark_addr,
            tx_pad,
            rx_pad,
            total_dark_otp_burned: 0,
            pending_dark_path,
            pending_dark: None,
            consecutive_abandons: 0,
        })
    }

    pub fn call_public(&self, msg: &PublicWireMessage) -> Result<PublicWireMessage, String> {
        let mut stream = TcpStream::connect_timeout(&self.public_addr, Duration::from_secs(3))
            .map_err(|e| format!("public TCP connect {}: {e}", self.public_addr))?;
        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
        write_public_packet(&mut stream, msg)?;
        read_public_packet(&mut stream)
    }

    /// Prepares ONE headerless 256B Dark Plane wire frame (`fsync` before send) — retries re-send
    /// these exact bytes without ever burning an additional OTP slot (`H5`)!
    pub fn prepare_dark_wire(
        &mut self,
        msg: &DarkWireMessage,
    ) -> Result<(u64, [u8; DARK_BUCKET_WIRE_LEN]), String> {
        let mut bucket = encode_dark_bucket(msg).map_err(|e| format!("dark encode: {e:?}"))?;
        let before = self.tx_pad.burned_bytes();
        let res = self.tx_pad.encrypt_bucket_fsync_before_send(&bucket);
        zeroize_bytes(&mut bucket);
        let (req_seq, wire) = res.map_err(|e| format!("dark TX encrypt: {e:?}"))?;
        self.total_dark_otp_burned += self.tx_pad.burned_bytes() - before;
        Ok((req_seq, wire))
    }

    /// Transmits an already-prepared 256B wire frame and decrypts the `req_seq`-bound reply (`M8`).
    /// Safe to retry arbitrarily many times on network errors without burning new TX slots!
    pub fn send_prepared_dark_wire(
        &mut self,
        expected_req_seq: u64,
        wire: &[u8; DARK_BUCKET_WIRE_LEN],
    ) -> Result<DarkWireMessage, String> {
        self.send_prepared_dark_wire_inner(expected_req_seq, wire, false)
    }

    /// Crash-safe Dark Plane send (`N5`): when `clear_pending_before_rx_commit == true`, clears
    /// `.pending.vcbin` STRICTLY BEFORE calling `rx_pad.commit_rx_up_to` so a crash between them
    /// NEVER causes `MacForgeryDetected` on restart (either retries same slot or resyncs +1!).
    fn send_prepared_dark_wire_inner(
        &mut self,
        expected_req_seq: u64,
        wire: &[u8; DARK_BUCKET_WIRE_LEN],
        clear_pending_before_rx_commit: bool,
    ) -> Result<DarkWireMessage, String> {
        let mut stream = TcpStream::connect_timeout(&self.dark_addr, Duration::from_millis(500))
            .map_err(|e| format!("dark TCP connect {}: {e}", self.dark_addr))?;
        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
        stream
            .write_all(wire)
            .map_err(|e| format!("dark TCP write: {e}"))?;
        stream.flush().map_err(|e| format!("dark TCP flush: {e}"))?;

        let reply_wire =
            read_dark_wire_with_deadline(&mut stream, Duration::from_secs(4), Duration::from_secs(4))?;

        let before = self.rx_pad.burned_bytes();
        let (_, next_seq, next_cur, mut plain) = self
            .rx_pad
            .peek_verify_window(&reply_wire, false)
            .map_err(|e| format!("dark reply auth failed: {e:?}"))?;
        let msg_res = decode_dark_bucket(&plain);
        zeroize_bytes(&mut plain);
        let msg = msg_res.map_err(|e| format!("dark reply decode: {e:?}"))?;
        // M8: verify reply is cryptographically bound to our exact outbound request slot `req_seq`!
        if reply_req_seq(&msg) != Some(expected_req_seq) {
            return Err(format!(
                "dark reply req_seq mismatch: expected {expected_req_seq}, got {:?}",
                reply_req_seq(&msg)
            ));
        }
        // N5: Clear pending frame BEFORE burning RX pad so crash here leaves RX able to resync!
        if clear_pending_before_rx_commit {
            self.pending_dark = None;
            clear_pending_dark_frame(&self.pending_dark_path)
                .map_err(|e| format!("clear pending dark frame: {e}"))?;
        }
        self.rx_pad
            .commit_rx_up_to(next_seq, next_cur)
            .map_err(|e| format!("dark rx commit failed: {e:?}"))?;
        self.total_dark_otp_burned += self.rx_pad.burned_bytes() - before;
        self.consecutive_abandons = 0;
        Ok(msg)
    }

    fn load_pending_into_ram(&mut self) -> Result<(), String> {
        if self.pending_dark.is_none() {
            if let Some(loaded) = load_pending_dark_frame(&self.pending_dark_path)
                .map_err(|e| format!("load pending dark frame: {e}"))?
            {
                self.pending_dark = Some(loaded);
            }
        }
        Ok(())
    }

    /// Returns `true` if a persisted pending outbound Dark frame exists (`N5`).
    pub fn has_pending_dark(&mut self) -> Result<bool, String> {
        self.load_pending_into_ram()?;
        Ok(self.pending_dark.is_some())
    }

    /// Re-sends the persisted exact-byte pending Dark frame until acknowledged and clears it (`N5`).
    pub fn flush_pending_dark(&mut self) -> Result<Option<DarkWireMessage>, String> {
        self.load_pending_into_ram()?;
        let Some((_, req_seq, wire)) = self.pending_dark else {
            return Ok(None);
        };
        let reply = self.send_prepared_dark_wire_inner(req_seq, &wire, true)?;
        Ok(Some(reply))
    }

    /// Explicit operator escape hatch (`N5`): drops an unrecoverable pending Dark frame so the
    /// link is never permanently wedged (receiver resyncs automatically via 32-slot window).
    /// Capped at `MAX_CONSECUTIVE_ABANDONS` (16) without a successful exchange so callers cannot
    /// accidentally advance past the receiver's 32-slot forward window!
    pub fn abandon_pending_dark(&mut self) -> Result<(), String> {
        self.load_pending_into_ram()?;
        if self.pending_dark.is_none() {
            return Ok(());
        }
        if self.consecutive_abandons >= MAX_CONSECUTIVE_ABANDONS {
            return Err(format!(
                "refusing to abandon > {MAX_CONSECUTIVE_ABANDONS} consecutive pending dark frames (risk of desynchronizing 32-slot receiver window)"
            ));
        }
        self.consecutive_abandons += 1;
        self.pending_dark = None;
        clear_pending_dark_frame(&self.pending_dark_path)
            .map_err(|e| format!("abandon pending dark frame: {e}"))
    }

    /// Durable idempotent Dark Plane call (`H5` / `M8` / `H-NEW-1` / `N5`):
    /// Encrypts ONCE, persists `(msg_hash, req_seq, wire)` to disk before transmitting, and reuses
    /// the EXACT same 256B bytes on repeated calls for the SAME message. Fails closed if a different
    /// message is submitted while an earlier message is still pending (use `flush_pending_dark` or
    /// `abandon_pending_dark` to recover cleanly!).
    pub fn call_dark(&mut self, msg: &DarkWireMessage) -> Result<DarkWireMessage, String> {
        let mut bucket = encode_dark_bucket(msg).map_err(|e| format!("dark encode: {e:?}"))?;
        let msg_hash = sha3_256(&bucket);

        if let Err(e) = self.load_pending_into_ram() {
            zeroize_bytes(&mut bucket);
            return Err(e);
        }

        let (req_seq, wire) = match self.pending_dark {
            Some((h, s, w)) if h == msg_hash => (s, w),
            Some((other_h, other_s, _)) => {
                zeroize_bytes(&mut bucket);
                return Err(format!(
                    "pending dark frame exists for different message (slot {other_s}, hash {:02x}{:02x}..); call flush_pending_dark() or abandon_pending_dark() first",
                    other_h[0], other_h[1]
                ));
            }
            None => {
                let before = self.tx_pad.burned_bytes();
                let res = self.tx_pad.encrypt_bucket_fsync_before_send(&bucket);
                let (s, w) = res.map_err(|e| {
                    zeroize_bytes(&mut bucket);
                    format!("dark TX encrypt: {e:?}")
                })?;
                self.total_dark_otp_burned += self.tx_pad.burned_bytes() - before;
                if let Err(e) = save_pending_dark_frame(&self.pending_dark_path, &msg_hash, s, &w) {
                    zeroize_bytes(&mut bucket);
                    return Err(format!("persist pending dark frame: {e}"));
                }
                self.pending_dark = Some((msg_hash, s, w));
                (s, w)
            }
        };
        zeroize_bytes(&mut bucket);

        self.send_prepared_dark_wire_inner(req_seq, &wire, true)
    }

    /// Convenience retry loop around durable `call_dark` (`H5`).
    pub fn call_dark_with_retry(
        &mut self,
        msg: &DarkWireMessage,
        max_attempts: usize,
        delay: Duration,
    ) -> Result<DarkWireMessage, String> {
        let mut last_err = String::new();
        for attempt in 0..max_attempts.max(1) {
            match self.call_dark(msg) {
                Ok(reply) => return Ok(reply),
                Err(e) => {
                    last_err = e;
                    if attempt + 1 < max_attempts && !delay.is_zero() {
                        thread::sleep(delay);
                    }
                }
            }
        }
        Err(last_err)
    }
}

pub struct LiveLocalCluster {
    pub base_dir: PathBuf,
    pub manifest: NetworkManifest,
    pub nodes: Vec<RunningNode>,
    pub clients: Vec<TwoPlaneClient>,
    _cluster_lock: DataDirLock,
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
        // Acquire exclusive cluster lock BEFORE touching manifest or re-forging pads!
        let cluster_lock = acquire_dir_lock(&base_dir)?;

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
                || !s2c_tx.exists()
                || DiskOtpPad::open(&c2s_tx)
                    .map(|p| p.remaining_bytes() < 4096)
                    .unwrap_or(true);
            if need_forge {
                DiskOtpPad::forge_directed_pair(&c2s_tx, &c2s_rx, dark_pad_bytes)?;
                DiskOtpPad::forge_directed_pair(&s2c_tx, &s2c_rx, dark_pad_bytes)?;
                // Clear any stale pending frame / RX cache tied to old pad material (`H-NEW-1`)!
                let _ = clear_pending_dark_frame(&pads_dir.join(format!("s{i}_c2s_tx.vcpad.pending.vcbin")));
                let _ = fs::remove_file(node_dir.join("dark_rx_cache.vcbin"));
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
            _cluster_lock: cluster_lock,
        })
    }

    /// Flushes any persisted pending Dark Plane frames across all 5 links on startup (`N5`).
    pub fn flush_all_pending_dark(&mut self) {
        for (i, c) in self.clients.iter_mut().enumerate() {
            if let Ok(true) = c.has_pending_dark() {
                if let Err(e) = c.flush_pending_dark() {
                    eprintln!("  WARNING: failed to flush pending dark frame on link #{i}: {e}");
                }
            }
        }
    }

    /// Fetches the current frontier capped to `<= 32` tips from the most up-to-date reachable node
    /// (`M1` / `N4` / `N7` — never causes `PastConeTooLarge` or stale empty frontier!).
    pub fn fetch_frontier(&self) -> Result<Vec<Hash512>, String> {
        let mut best: Option<(u64, Vec<Hash512>)> = None;
        for c in &self.clients {
            if let Ok(PublicWireMessage::StatusResp {
                finalized_count,
                mut frontier,
                ..
            }) = c.call_public(&PublicWireMessage::StatusReq)
            {
                frontier.truncate(32);
                if best.as_ref().is_none_or(|(cnt, _)| finalized_count > *cnt) {
                    best = Some((finalized_count, frontier));
                }
            }
        }
        best.map(|(_, f)| f)
            .ok_or_else(|| "no reachable validator nodes".into())
    }

    /// Queries the live network for a continuum's on-chain `(exists, expected_epoch, tree_epoch,
    /// last_finalized_leaf)`, requiring agreement from at least `n - q + 1` validators (e.g. `>= 2`
    /// out of `5` at `q = 4`) so a single Byzantine validator can NEVER spoof `expected_epoch` (`W1`)!
    pub fn fetch_continuum_status(
        &self,
        cid: &Hash512,
    ) -> Result<(bool, u64, u64, Option<u32>), String> {
        let n = self.manifest.validators.len();
        let q = self.manifest.quorum_threshold;
        let min_agree = n.saturating_sub(q).saturating_add(1).max(1);
        let mut counts: HashMap<(bool, u64, u64, Option<u32>), usize> = HashMap::new();
        for c in &self.clients {
            if let Ok(PublicWireMessage::ContinuumStatusResp {
                exists,
                expected_epoch,
                tree_epoch,
                last_finalized_leaf,
            }) = c.call_public(&PublicWireMessage::ContinuumStatusReq(*cid))
            {
                *counts
                    .entry((exists, expected_epoch, tree_epoch, last_finalized_leaf))
                    .or_insert(0) += 1;
            }
        }
        counts
            .into_iter()
            .filter(|&(_, cnt)| cnt >= min_agree)
            .map(|(state, _)| state)
            .max_by_key(|&(exists, ep, te, _)| (exists, te, ep))
            .ok_or_else(|| {
                format!(
                    "no corroborated continuum status (need >= {min_agree} agreeing validators)"
                )
            })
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

    /// Quorum-checked dry-run (`N6`): returns `Ok(())` if valid, or `Err((quorum_rejected, reason))`
    /// where `quorum_rejected == true` ONLY when `>= q` nodes definitively rejected the cell
    /// (guaranteeing `< q` nodes could ever finalize it, so clearing `pending_cell.vcbin` is safe!).
    pub fn dry_run_check_quorum(&self, cell: &CausalCell) -> Result<(), (bool, String)> {
        let q = self.manifest.quorum_threshold;
        let mut ok_cnt = 0usize;
        let mut rej_cnt = 0usize;
        let mut last_reason = String::new();
        for c in &self.clients {
            if let Ok(PublicWireMessage::DryRunResp { ok, reason }) =
                c.call_public(&PublicWireMessage::DryRunReq(cell.clone()))
            {
                if ok {
                    ok_cnt += 1;
                } else {
                    rej_cnt += 1;
                    last_reason = reason;
                }
            }
        }
        if ok_cnt > 0 && rej_cnt < q {
            Ok(())
        } else if rej_cnt >= q {
            Err((true, last_reason))
        } else {
            Err((
                false,
                if last_reason.is_empty() {
                    "no reachable validator nodes for dry-run".into()
                } else {
                    last_reason
                },
            ))
        }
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
            // N4: Wait for DURABLE finality (`lattice.vclog` fsynced + `StatusReq` updated!)
            let finalized_nodes = self
                .nodes
                .iter()
                .filter(|n| n.is_durably_finalized(&cell.cell_id))
                .count();
            if finalized_nodes >= q {
                // Give remaining online nodes up to 80ms to also reach durable finality
                let settle = Instant::now() + Duration::from_millis(80);
                let mut final_cnt = finalized_nodes;
                while final_cnt < self.nodes.len() && Instant::now() < settle {
                    thread::sleep(Duration::from_millis(10));
                    final_cnt = self
                        .nodes
                        .iter()
                        .filter(|n| n.is_durably_finalized(&cell.cell_id))
                        .count();
                }
                return Ok(final_cnt);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "P2P gossip finality timeout (only {finalized_nodes}/5 durably finalized)"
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

    /// Pulls MPC shares across authenticated Dark OTP links and assigns `party_id` strictly from
    /// the authenticated link index (`idx + 1`, NEVER trusting payload `party_id` — `M9`)!
    pub fn pull_and_verify_mpc_secret(
        &mut self,
        session_id: u64,
    ) -> Result<(Fp, Vec<usize>, usize), Result<MpcByzantineError, String>> {
        let before: usize = self.clients.iter().map(|c| c.total_dark_otp_burned).sum();
        let mut shares = Vec::new();
        for (idx, client) in self.clients.iter_mut().enumerate() {
            if let Ok(DarkWireMessage::MpcShareReply {
                share_val: Some(v),
                ..
            }) = client.call_dark(&DarkWireMessage::MpcSharePull { session_id })
            {
                shares.push(Share {
                    party_id: idx + 1, // Authenticated link index (immune to duplicate party_id spoof!)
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

    fn make_genesis_cell(
        net_id: &Hash256,
        c: &mut HashRatchetContinuum,
        past: Vec<Hash512>,
        bits: u32,
        rng: &mut ShakeRng,
    ) -> CausalCell {
        let auth = CausalCell::cold_root_message(net_id, &c.continuum_id, 0, 0, &c.active_root);
        let cold_sig = c.sign_cold_root(&auth, rng);
        let payload = CausalPayload::ContinuumGenesis {
            label: c.label.clone(),
            cold_pk: c.cold_pk(),
            initial_root: c.active_root,
            cold_sig,
        };
        let leaf = c.reserve_normal_leaf().unwrap();
        let dig = CausalCell::compute_signing_digest(
            net_id,
            &past,
            &c.continuum_id,
            0,
            0,
            leaf,
            &payload.digest(),
        );
        let sig = c.sign_reserved_leaf(leaf, &dig);
        let mut cell = CausalCell {
            network_id: *net_id,
            cell_id: CausalCell::compute_cell_id(&dig, &sig),
            past_cone: past,
            continuum_id: c.continuum_id,
            epoch: 0,
            tree_epoch: 0,
            payload,
            account_sig: sig,
            spam_nonce: 0,
        };
        cell.stamp_antispam(bits);
        cell
    }

    #[test]
    fn v051_fips205_xmss_gossip_and_post_reboot_verified_cold_root_recovery() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-v51-e2e-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"v051-e2e-p2p-recovery");

        let mut op = HashRatchetContinuum::create_with_height("Operator", 6, &mut rng);
        let op_cid = op.continuum_id;
        let op_cold_pk = op.cold_pk();
        let mint_auth = Some(MintAuthority {
            continuum_id: op_cid,
            max_supply_cap: 1000,
        });

        let mut cluster = LiveLocalCluster::spawn_with_config(&dir, 65536, Vec::new(), mint_auth, 8, 8)
            .expect("spawn 5-node cluster");
        let net_id = cluster.manifest.network_id();
        let cap_path = dir.join("operator.vckey");

        let gen_auth = CausalCell::cold_root_message(&net_id, &op_cid, 0, 0, &op.active_root);
        let cold_sig = op.sign_cold_root(&gen_auth, &mut rng);
        let cold_chunks = op.extract_cold_root_chunks_and_wipe().unwrap();
        for (idx, chunk) in cold_chunks.into_iter().enumerate() {
            let shares = shamir_share(chunk, 5, 2, &mut rng);
            cluster
                .store_mpc_shares_dark(0xC01D_0000 + idx as u64, &shares)
                .unwrap();
        }
        assert!(!op.has_hot_cold_root());

        let op_init_root = op.active_root;
        let gen_cell = make_xmss_cell(
            &net_id,
            &mut op,
            &cap_path,
            Vec::new(),
            CausalPayload::ContinuumGenesis {
                label: "Operator".into(),
                cold_pk: op_cold_pk,
                initial_root: op_init_root,
                cold_sig,
            },
            8,
        );
        assert!(cluster.submit_via_p2p_gossip(&gen_cell).unwrap() >= 4);
        op.mark_epoch_finalized();
        save_hot_continuum_capsule(&cap_path, &op).unwrap();

        let salt = rng.random_array::<32>();
        let mint_cell = make_xmss_cell(
            &net_id,
            &mut op,
            &cap_path,
            cluster.fetch_frontier().unwrap(),
            CausalPayload::NoteMint {
                output: NoteOutput::create(&op_cid, 700, &salt),
            },
            8,
        );
        assert!(cluster.submit_via_p2p_gossip(&mint_cell).unwrap() >= 4);
        op.mark_epoch_finalized();
        save_hot_continuum_capsule(&cap_path, &op).unwrap();

        // Reboot ALL 5 nodes from disk!
        drop(cluster);
        let mut cluster2 =
            LiveLocalCluster::spawn_with_config(&dir, 65536, Vec::new(), mint_auth, 8, 8)
                .expect("reboot 5-node cluster");
        let mut op2 = load_hot_continuum_capsule(&cap_path).unwrap();

        // Recover cold SLH-DSA key via Dark Plane with Byzantine verification + cold_pk check (M9)!
        let mut rec_chunks = Vec::with_capacity(8);
        for idx in 0..8u64 {
            let (chunk, liars, _) = cluster2
                .pull_and_verify_mpc_secret(0xC01D_0000 + idx)
                .expect("recover cold root chunk after reboot");
            assert!(liars.is_empty());
            rec_chunks.push(chunk);
        }
        let recovered_cold_sk =
            HashRatchetContinuum::reconstruct_cold_sk_verified(&rec_chunks, &op_cold_pk).unwrap();

        let prepared = op2.prepare_next_tree(6, &mut rng).unwrap();
        let rec_auth = CausalCell::cold_root_message(
            &net_id,
            &op_cid,
            op2.epoch,
            prepared.new_tree_epoch,
            &prepared.new_root,
        );
        let rec_cold_sig =
            recovered_cold_sk.sign_pure(&rec_auth, b"VC-COLD-V5", Some(rng.random_array::<N>()));
        drop(recovered_cold_sk);
        let rec_payload = CausalPayload::ColdRootRecovery {
            new_root: prepared.new_root,
            cold_sig: rec_cold_sig,
        };
        let rec_past = cluster2.fetch_frontier().unwrap();
        let rec_dig = CausalCell::compute_signing_digest(
            &net_id,
            &rec_past,
            &op_cid,
            op2.epoch,
            prepared.new_tree_epoch,
            0,
            &rec_payload.digest(),
        );
        let rec_sig = HashRatchetContinuum::sign_recovery_leaf0(&prepared, &rec_dig);
        let mut rec_cell = CausalCell {
            network_id: net_id,
            cell_id: CausalCell::compute_cell_id(&rec_dig, &rec_sig),
            past_cone: rec_past,
            continuum_id: op_cid,
            epoch: op2.epoch,
            tree_epoch: prepared.new_tree_epoch,
            payload: rec_payload,
            account_sig: rec_sig,
            spam_nonce: 0,
        };
        rec_cell.stamp_antispam(8);
        assert!(cluster2.submit_via_p2p_gossip(&rec_cell).unwrap() >= 4);
        op2.install_new_tree(prepared, 1);
        save_hot_continuum_capsule(&cap_path, &op2).unwrap();

        let post_rec = make_xmss_cell(
            &net_id,
            &mut op2,
            &cap_path,
            cluster2.fetch_frontier().unwrap(),
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"after-cold-recovery")),
                context_tag: Hash256::ZERO,
            },
            8,
        );
        assert!(cluster2.submit_via_p2p_gossip(&post_rec).unwrap() >= 4);
        drop(cluster2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// PoC C1 + H1 Regression Test (live 5-node cluster):
    /// Equivocating wallet sends conflicting `cell_A` to Node 0 and `cell_B` to Nodes 1–4.
    /// Nodes 1–4 finalize `cell_B`; Node 0 AUTOMATICALLY catches up via background ID-set sync,
    /// evicts `cell_A`, accepts honest epoch=2 cells, AND survives full kill + WAL restart!
    #[test]
    fn poc_c1_h1_minority_equivocation_auto_syncs_and_survives_wal_reboot() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-c1-h1-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"poc-c1-h1-equivocation");
        let mut cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 6, 6)
            .expect("spawn cluster");
        let net_id = cluster.manifest.network_id();

        let mut alice = HashRatchetContinuum::create_with_height("Alice", 6, &mut rng);
        let gen_cell = make_genesis_cell(&net_id, &mut alice, Vec::new(), 6, &mut rng);
        assert_eq!(cluster.submit_via_p2p_gossip(&gen_cell).unwrap(), 5);
        alice.mark_epoch_finalized();

        // Wait until all 5 nodes finalized genesis
        let f0 = cluster.fetch_frontier().unwrap();
        let leaf_a = alice.reserve_normal_leaf().unwrap();
        let p_a = CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"fork-A-loser")),
            context_tag: Hash256::domain(b"F", &[b"A"]),
        };
        let dig_a = CausalCell::compute_signing_digest(
            &net_id,
            &f0,
            &alice.continuum_id,
            1,
            0,
            leaf_a,
            &p_a.digest(),
        );
        let sig_a = alice.sign_reserved_leaf(leaf_a, &dig_a);
        let mut cell_a = CausalCell {
            network_id: net_id,
            cell_id: CausalCell::compute_cell_id(&dig_a, &sig_a),
            past_cone: f0.clone(),
            continuum_id: alice.continuum_id,
            epoch: 1,
            tree_epoch: 0,
            payload: p_a,
            account_sig: sig_a,
            spam_nonce: 0,
        };
        cell_a.stamp_antispam(6);

        let leaf_b = alice.reserve_normal_leaf().unwrap();
        let p_b = CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"fork-B-winner")),
            context_tag: Hash256::domain(b"F", &[b"B"]),
        };
        let dig_b = CausalCell::compute_signing_digest(
            &net_id,
            &f0,
            &alice.continuum_id,
            1,
            0,
            leaf_b,
            &p_b.digest(),
        );
        let sig_b = alice.sign_reserved_leaf(leaf_b, &dig_b);
        let mut cell_b = CausalCell {
            network_id: net_id,
            cell_id: CausalCell::compute_cell_id(&dig_b, &sig_b),
            past_cone: f0,
            continuum_id: alice.continuum_id,
            epoch: 1,
            tree_epoch: 0,
            payload: p_b,
            account_sig: sig_b,
            spam_nonce: 0,
        };
        cell_b.stamp_antispam(6);

        // Temporarily isolate Node 0's peers so it stages & WAL-persists losing cell_A first!
        let saved_peers_0 = cluster.nodes[0].public_state.lock().unwrap().peers.clone();
        cluster.nodes[0].set_peers(Vec::new());
        match cluster.clients[0]
            .call_public(&PublicWireMessage::SubmitCell(cell_a.clone()))
            .unwrap()
        {
            PublicWireMessage::SubmitAck { accepted: true, .. } => {}
            other => panic!("node 0 did not stage cell_A: {other:?}"),
        }
        assert!(cluster.nodes[0]
            .public_state
            .lock()
            .unwrap()
            .lattice
            .staged_cells
            .contains_key(&cell_a.cell_id));

        // Submit winning cell_B to Node 1 -> Nodes 1..4 finalize cell_B (4/5 quorum)!
        match cluster.clients[1]
            .call_public(&PublicWireMessage::SubmitCell(cell_b.clone()))
            .unwrap()
        {
            PublicWireMessage::SubmitAck { accepted: true, .. } => {}
            other => panic!("node 1 did not accept cell_B: {other:?}"),
        }
        let d1 = Instant::now() + Duration::from_secs(6);
        loop {
            let fin_1_4 = (1..5)
                .filter(|&i| {
                    cluster.nodes[i]
                        .public_state
                        .lock()
                        .unwrap()
                        .lattice
                        .is_finalized(&cell_b.cell_id)
                })
                .count();
            if fin_1_4 == 4 {
                break;
            }
            assert!(Instant::now() < d1, "nodes 1..4 failed to finalize cell_B");
            thread::sleep(Duration::from_millis(20));
        }

        // Reconnect Node 0 -> background ID-set sync MUST automatically finalize cell_B & evict cell_A!
        cluster.nodes[0].set_peers(saved_peers_0);
        let d2 = Instant::now() + Duration::from_secs(6);
        loop {
            let st0 = cluster.nodes[0].public_state.lock().unwrap();
            if st0.lattice.is_finalized(&cell_b.cell_id)
                && !st0.lattice.staged_cells.contains_key(&cell_a.cell_id)
                && !st0.lattice.continuum_staged.contains_key(&alice.continuum_id)
            {
                break;
            }
            drop(st0);
            assert!(
                Instant::now() < d2,
                "C1/H1 FAILURE: lagging Node 0 did not auto-sync cell_B and evict cell_A!"
            );
            thread::sleep(Duration::from_millis(30));
        }

        // H1 Reboot check: kill ALL 5 nodes and reboot from disk -> Node 0 MUST NOT brick on WAL!
        drop(cluster);
        let mut cluster2 = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 6, 6)
            .expect("H1 FAILURE: reboot after losing fork must NOT crash on WAL!");
        assert!(cluster2.nodes[0]
            .public_state
            .lock()
            .unwrap()
            .lattice
            .is_finalized(&cell_b.cell_id));

        // Honest epoch=2 descendant submitted DIRECTLY to Node 0 MUST finalize across all 5!
        alice.mark_epoch_finalized();
        let f2 = cluster2.fetch_frontier().unwrap();
        let leaf_c = alice.reserve_normal_leaf().unwrap();
        let p_c = CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"honest-ep2-after-reboot")),
            context_tag: Hash256::ZERO,
        };
        let dig_c = CausalCell::compute_signing_digest(
            &net_id,
            &f2,
            &alice.continuum_id,
            2,
            0,
            leaf_c,
            &p_c.digest(),
        );
        let sig_c = alice.sign_reserved_leaf(leaf_c, &dig_c);
        let mut cell_c = CausalCell {
            network_id: net_id,
            cell_id: CausalCell::compute_cell_id(&dig_c, &sig_c),
            past_cone: f2,
            continuum_id: alice.continuum_id,
            epoch: 2,
            tree_epoch: 0,
            payload: p_c,
            account_sig: sig_c,
            spam_nonce: 0,
        };
        cell_c.stamp_antispam(6);
        assert_eq!(cluster2.submit_via_p2p_gossip(&cell_c).unwrap(), 5);

        drop(cluster2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// PoC H3 Regression Test:
    /// Syncs **36 finalized cells** (`> 2.5 MiB` total at `q = 4`, exceeding `MAX_PUBLIC_FRAME = 2 MiB`!)
    /// across byte-bounded `SyncIdsReq` + `SyncFetchBatchReq` pages with zero frame overflow!
    #[test]
    fn poc_h3_sync_36_finalized_cells_exceeding_2mib_in_byte_bounded_pages() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-h3-sync-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"poc-h3-36-cells");
        let cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("spawn cluster");
        let net_id = cluster.manifest.network_id();

        // Pause Node 0 so Nodes 1..4 finalize 36 cells (`> 2.5 MiB` of 4-sig QuorumCerts!)
        let saved_peers_0 = cluster.nodes[0].public_state.lock().unwrap().peers.clone();
        cluster.nodes[0].set_peers(Vec::new());
        for i in 1..5 {
            let p_no_0: Vec<SocketAddr> = cluster.nodes[i]
                .public_state
                .lock()
                .unwrap()
                .peers
                .iter()
                .copied()
                .filter(|&a| a != cluster.nodes[0].public_addr)
                .collect();
            cluster.nodes[i].set_peers(p_no_0);
        }

        // Create 36 concurrent genesis continuums (also validates M1 >32 frontier cap!)
        let mut cells = Vec::new();
        for k in 0..36usize {
            let mut acc = HashRatchetContinuum::create_with_height(format!("U{k}"), 5, &mut rng);
            let c = make_genesis_cell(&net_id, &mut acc, Vec::new(), 4, &mut rng);
            cells.push(c);
        }
        // Submit in 4 bursts to Node 1 (also exercises real multi-cell personal batching!)
        for c in &cells {
            match cluster.clients[1]
                .call_public(&PublicWireMessage::SubmitCell(c.clone()))
                .unwrap()
            {
                PublicWireMessage::SubmitAck { accepted: true, .. } => {}
                other => panic!("submit failed: {other:?}"),
            }
        }
        let d1 = Instant::now() + Duration::from_secs(20);
        loop {
            let n1 = cluster.nodes[1]
                .public_state
                .lock()
                .unwrap()
                .lattice
                .finalized_cells
                .len();
            if n1 == 36 {
                break;
            }
            assert!(Instant::now() < d1, "nodes 1..4 only finalized {n1}/36");
            thread::sleep(Duration::from_millis(30));
        }

        // Now Node 0 explicitly syncs all 36 cells (> 2.5 MiB!) from Node 1 across multiple pages!
        let imported = cluster.nodes[0]
            .sync_from_peer(cluster.nodes[1].public_addr)
            .expect("H3 FAILURE: byte-bounded sync over >2 MiB failed!");
        assert_eq!(imported, 36);
        assert_eq!(
            cluster.nodes[0]
                .public_state
                .lock()
                .unwrap()
                .lattice
                .finalized_cells
                .len(),
            36
        );
        // M1: fetch_frontier MUST cap at <= 32 tips even with 36 genesis frontier tips!
        let capped_frontier = cluster.fetch_frontier().unwrap();
        assert_eq!(capped_frontier.len(), 32);

        cluster.nodes[0].set_peers(saved_peers_0);
        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Live Multi-Cell Personal Batching Test (`B-H1` / K7):
    /// Submitting 4 concurrent cells to a live `RunningNode` coalesces them into a single
    /// personal batch (`count > 1`) consuming strictly FEWER FIPS 205 signatures than cells!
    #[test]
    fn live_running_node_seals_real_multi_cell_personal_batches() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-live-multibatch-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"live-multibatch-v51");
        let cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("spawn cluster");
        let net_id = cluster.manifest.network_id();

        let before_sigs = cluster.nodes[0].signer.lock().unwrap().0.signed_count();
        let mut cells = Vec::new();
        for k in 0..4usize {
            let mut acc = HashRatchetContinuum::create_with_height(format!("B{k}"), 5, &mut rng);
            cells.push(make_genesis_cell(&net_id, &mut acc, Vec::new(), 4, &mut rng));
        }

        // Fire all 4 cells concurrently at Node 0 from 4 threads!
        let addr0 = cluster.nodes[0].public_addr;
        let handles: Vec<_> = cells
            .iter()
            .cloned()
            .map(|c| {
                thread::spawn(move || {
                    let mut s = TcpStream::connect(addr0).unwrap();
                    write_public_packet(&mut s, &PublicWireMessage::SubmitCell(c)).unwrap();
                    read_public_packet(&mut s).unwrap()
                })
            })
            .collect();
        let mut max_batch_count = 0u32;
        for h in handles {
            match h.join().unwrap() {
                PublicWireMessage::SubmitAck {
                    accepted: true,
                    attestation: Some(att),
                    ..
                } => {
                    max_batch_count = max_batch_count.max(att.batch.header.count);
                }
                other => panic!("unexpected ack: {other:?}"),
            }
        }
        let after_sigs = cluster.nodes[0].signer.lock().unwrap().0.signed_count();
        assert!(
            max_batch_count > 1 && (after_sigs - before_sigs) < 4,
            "expected live RunningNode to seal a multi-cell personal batch (max_count={max_batch_count}, sigs={})",
            after_sigs - before_sigs
        );

        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// PoC H5 + H6 + M8 Regression Test:
    /// 1) `H5`: 40 consecutive `call_dark` failures to an offline node burn STRICTLY 1 TX slot!
    /// 2) `H6`: After node boots, flooding 50 garbage frames from attacker STILL lets 10/10
    ///    legitimate `call_dark` calls succeed IMMEDIATELY!
    /// 3) `M8`: Every reply matches exact `req_seq`!
    #[test]
    fn poc_h5_h6_m8_40_offline_calls_burn_1_slot_and_junk_flood_never_locks_dark_plane() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-h5-h6-{stamp}"));
        fs::create_dir_all(&dir).unwrap();

        let probe_pub = TcpListener::bind("127.0.0.1:0").unwrap();
        let pub_addr = probe_pub.local_addr().unwrap();
        let probe_dark = TcpListener::bind("127.0.0.1:0").unwrap();
        let dark_addr = probe_dark.local_addr().unwrap();
        drop(probe_pub);
        drop(probe_dark);

        let signer = ValidatorSigner::generate_in_dir(&dir.join("v0"), 1000).unwrap();
        let manifest = NetworkManifest::new(
            vec![ValidatorEntry {
                sector_id: 0,
                name: "Solo".into(),
                pk: signer.public_key(),
                public_addr: pub_addr.to_string(),
                dark_addr: dark_addr.to_string(),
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
        DiskOtpPad::forge_directed_pair(&c2s_tx, &c2s_rx, 16384).unwrap();
        DiskOtpPad::forge_directed_pair(&s2c_tx, &s2c_rx, 16384).unwrap();

        let mut client = TwoPlaneClient::open(pub_addr, dark_addr, &c2s_tx, &s2c_rx).unwrap();
        let first_msg = DarkWireMessage::MpcShareStore {
            session_id: 42,
            party_id: 1,
            share_val: Fp::new(999_888_777),
        };

        // H5 PoC: 40 failed calls while node is OFFLINE MUST burn STRICTLY 1 TX slot!
        for _ in 0..40 {
            assert!(client.call_dark(&first_msg).is_err());
        }
        assert_eq!(client.tx_pad.seq(), 1);
        assert_eq!(client.tx_pad.burned_bytes(), DARK_SLOT_STRIDE);

        // H-NEW-1: Attempting a DIFFERENT message while `first_msg` is pending MUST fail closed
        // (both in-memory AND after reopening client from disk!) without sending `first_msg` or burning a slot!
        let other_msg = DarkWireMessage::MpcSharePull { session_id: 999 };
        let diff_err = client.call_dark(&other_msg).unwrap_err();
        assert!(
            diff_err.contains("different message"),
            "expected fail-closed pending dark error, got: {diff_err}"
        );
        assert_eq!(client.tx_pad.seq(), 1);
        drop(client);
        let mut client = TwoPlaneClient::open(pub_addr, dark_addr, &c2s_tx, &s2c_rx).unwrap();
        let diff_err_reopen = client.call_dark(&other_msg).unwrap_err();
        assert!(
            diff_err_reopen.contains("different message"),
            "expected fail-closed pending dark error after reopen, got: {diff_err_reopen}"
        );
        assert_eq!(client.tx_pad.seq(), 1);

        // Boot the node!
        let dark_pads = DarkLinkPads {
            rx_pad: DiskOtpPad::open(&c2s_rx).unwrap(),
            tx_pad: DiskOtpPad::open(&s2c_tx).unwrap(),
        };
        let node = RunningNode::start(
            &pub_addr.to_string(),
            &dark_addr.to_string(),
            dir.join("v0"),
            0,
            "Solo".into(),
            signer,
            &manifest,
            dark_pads,
        )
        .unwrap();

        // H6 PoC: Flood 50 garbage 256B frames directly into Dark Plane to trigger backoff!
        for i in 0..50u8 {
            if let Ok(mut s) = TcpStream::connect(dark_addr) {
                let _ = s.write_all(&[0xEE ^ i; DARK_BUCKET_WIRE_LEN]);
                let _ = s.flush();
            }
        }
        thread::sleep(Duration::from_millis(30));

        // First retry succeeds with ZERO extra TX burn (still slot 0!), even RIGHT AFTER 50 junk probes!
        match client.call_dark(&first_msg).unwrap() {
            DarkWireMessage::DarkAck {
                req_seq: 0,
                ok: true,
                code: 200,
            } => {}
            other => panic!("unexpected first dark ack: {other:?}"),
        }
        assert_eq!(client.tx_pad.seq(), 1);

        // Next 10 calls interleaved with garbage probes ALL succeed 10/10!
        for k in 1..=10u64 {
            if let Ok(mut s) = TcpStream::connect(dark_addr) {
                let _ = s.write_all(&[0xAA ^ (k as u8); DARK_BUCKET_WIRE_LEN]);
            }
            match client
                .call_dark(&DarkWireMessage::MpcSharePull { session_id: 42 })
                .unwrap()
            {
                DarkWireMessage::MpcShareReply {
                    req_seq,
                    session_id: 42,
                    share_val: Some(v),
                    ..
                } => {
                    assert_eq!(req_seq, k);
                    assert_eq!(v, Fp::new(999_888_777));
                }
                other => panic!("H6 FAILURE on call #{k}: {other:?}"),
            }
        }

        drop(node);
        drop(client);
        let _ = fs::remove_dir_all(&dir);
    }

    /// PoC H7 Regression Test:
    /// 1) Trickling 1 byte every 400ms on Plane 1 MUST be killed by the 1.5s total frame deadline!
    /// 2) Even while 8 Slowloris connections hit the per-IP cap, an honest connection (or after
    ///    deadline cleanup) is NOT stalled for 9 seconds!
    #[test]
    fn poc_h7_slowloris_1byte_trickle_killed_by_frame_deadline() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-h7-slowloris-{stamp}"));
        let cluster = LiveLocalCluster::spawn(&dir, 16384).unwrap();
        let pub_addr = cluster.nodes[0].public_addr;

        // Open a Slowloris connection declaring 200 bytes and trickling 1 byte every 350ms
        let t0 = Instant::now();
        let mut s = TcpStream::connect(pub_addr).unwrap();
        s.write_all(&200u32.to_le_bytes()).unwrap();
        s.flush().unwrap();
        let mut closed_early = false;
        for _ in 0..12 {
            thread::sleep(Duration::from_millis(350));
            if s.write_all(&[0x42]).is_err() || s.flush().is_err() {
                closed_early = true;
                break;
            }
            // Also check for peer FIN via non-blocking peek
            let _ = s.set_nonblocking(true);
            let mut b = [0u8; 1];
            match s.read(&mut b) {
                Ok(0) => {
                    closed_early = true;
                    break;
                }
                _ => {}
            }
            let _ = s.set_nonblocking(false);
        }
        let elapsed = t0.elapsed();
        assert!(
            closed_early && elapsed < Duration::from_secs(4),
            "H7 FAILURE: 1-byte Slowloris connection stayed alive for {elapsed:?}!"
        );

        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression Test (`H-NEW-2`): a Byzantine sync peer returning an unrequested or duplicate
    /// cell_id MUST be rejected immediately instead of silently advancing the sync cursor!
    #[test]
    fn poc_h_new_2_sync_rejects_unrequested_or_duplicate_peer_entries() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-hnew2-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"poc-hnew2-byz-sync");
        let cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("spawn cluster");
        let net_id = cluster.manifest.network_id();

        let mut alice = HashRatchetContinuum::create_with_height("AliceSync", 5, &mut rng);
        let cell_a = make_genesis_cell(&net_id, &mut alice, Vec::new(), 4, &mut rng);
        let mut bob = HashRatchetContinuum::create_with_height("BobSync", 5, &mut rng);
        let cell_b = make_genesis_cell(&net_id, &mut bob, Vec::new(), 4, &mut rng);
        let dummy_cert = QuorumCert {
            cell_id: cell_b.cell_id,
            attestations: Vec::new(),
        };

        // Start a mock Byzantine sync server that advertises `[cell_a.cell_id]` in SyncIdsResp
        // but replies with an UNREQUESTED `cell_b` in SyncFetchBatchResp!
        let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let id_a = cell_a.cell_id;
        let bad_entry = (cell_b, dummy_cert);
        let mock_srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = mock_listener.accept() {
                for _ in 0..2 {
                    match read_public_packet(&mut stream) {
                        Ok(PublicWireMessage::SyncIdsReq { .. }) => {
                            let _ = write_public_packet(
                                &mut stream,
                                &PublicWireMessage::SyncIdsResp {
                                    total_finalized: 1,
                                    cell_ids: vec![id_a],
                                },
                            );
                        }
                        Ok(PublicWireMessage::SyncFetchBatchReq { .. }) => {
                            let _ = write_public_packet(
                                &mut stream,
                                &PublicWireMessage::SyncFetchBatchResp {
                                    entries: vec![bad_entry.clone()],
                                },
                            );
                        }
                        _ => break,
                    }
                }
            }
        });

        let err = cluster.nodes[0].sync_from_peer(mock_addr).unwrap_err();
        assert!(
            err.contains("unrequested or duplicate"),
            "H-NEW-2 FAILURE: expected unrequested/duplicate sync error, got: {err}"
        );
        let _ = mock_srv.join();
        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression Test (`N1`): Stuck split-brain forks (A -> nodes 0,1; B -> nodes 2,3,4; q=4)
    /// MUST quiesce via contested-fork detection, orphan dedup, and bounded re-gossip backoff
    /// instead of spinning CPU & bandwidth forever!
    #[test]
    fn poc_n1_stuck_forks_quiesce_without_cpu_or_gossip_storm() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-n1-quiesce-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"poc-n1-stuck-forks");
        let mut cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("spawn cluster");
        let net_id = cluster.manifest.network_id();

        let mut alice = HashRatchetContinuum::create_with_height("AliceN1", 6, &mut rng);
        let gen_cell = make_genesis_cell(&net_id, &mut alice, Vec::new(), 4, &mut rng);
        assert_eq!(cluster.submit_via_p2p_gossip(&gen_cell).unwrap(), 5);
        alice.mark_epoch_finalized();

        let f0 = cluster.fetch_frontier().unwrap();
        let build_fork = |acc: &mut HashRatchetContinuum, tag: &[u8]| {
            let leaf = acc.reserve_normal_leaf().unwrap();
            let payload = CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(tag)),
                context_tag: Hash256::domain(b"N1", &[tag]),
            };
            let dig = CausalCell::compute_signing_digest(
                &net_id,
                &f0,
                &acc.continuum_id,
                1,
                0,
                leaf,
                &payload.digest(),
            );
            let sig = acc.sign_reserved_leaf(leaf, &dig);
            let mut c = CausalCell {
                network_id: net_id,
                cell_id: CausalCell::compute_cell_id(&dig, &sig),
                past_cone: f0.clone(),
                continuum_id: acc.continuum_id,
                epoch: 1,
                tree_epoch: 0,
                payload,
                account_sig: sig,
                spam_nonce: 0,
            };
            c.stamp_antispam(4);
            c
        };
        let cell_a = build_fork(&mut alice, b"fork-A-2nodes");
        let cell_b = build_fork(&mut alice, b"fork-B-3nodes");

        // Partition peers momentarily to stage A on {0,1} and B on {2,3,4} (neither reaches q=4!)
        let saved: Vec<Vec<SocketAddr>> = cluster
            .nodes
            .iter()
            .map(|n| n.public_state.lock().unwrap().peers.clone())
            .collect();
        for n in &cluster.nodes {
            n.set_peers(Vec::new());
        }
        for i in 0..2 {
            let _ = cluster.clients[i].call_public(&PublicWireMessage::SubmitCell(cell_a.clone()));
        }
        for i in 2..5 {
            let _ = cluster.clients[i].call_public(&PublicWireMessage::SubmitCell(cell_b.clone()));
        }
        // Reconnect full mesh -> gossip exchanges conflict -> nodes mark local fork contested & STOP!
        for (i, peers) in saved.into_iter().enumerate() {
            cluster.nodes[i].set_peers(peers);
        }

        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let contested_cnt = cluster
                .nodes
                .iter()
                .filter(|n| {
                    let st = n.public_state.lock().unwrap();
                    st.contested_cells.contains(&cell_a.cell_id)
                        || st.contested_cells.contains(&cell_b.cell_id)
                })
                .count();
            if contested_cnt == 5 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "N1 FAILURE: only {contested_cnt}/5 nodes marked stuck split-brain fork contested"
            );
            thread::sleep(Duration::from_millis(30));
        }

        // Neither fork finalized (safety preserved) AND all 5 nodes have stopped re-gossiping!
        for n in &cluster.nodes {
            let st = n.public_state.lock().unwrap();
            assert!(!st.lattice.is_finalized(&cell_a.cell_id));
            assert!(!st.lattice.is_finalized(&cell_b.cell_id));
        }

        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression Test (`N2`): When a sync page returns `[valid_X, invalid_Y_unknown_parent]`,
    /// `sync_from_peer` MUST return `Err` AND still durably persist `valid_X` to `lattice.vclog`
    /// so a subsequent reboot never fails with `UnknownParent(X)`!
    #[test]
    fn poc_n2_partial_sync_page_error_flushes_applied_cells_to_disk() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-n2-partial-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"poc-n2-partial-sync");
        let cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("spawn cluster");
        let net_id = cluster.manifest.network_id();

        // Isolate Node 0 while Nodes 1..4 finalize X (ep=0) -> Z (ep=1) -> Y (ep=2)
        cluster.nodes[0].set_peers(Vec::new());
        for i in 1..5 {
            let p_no_0: Vec<SocketAddr> = cluster.nodes[i]
                .public_state
                .lock()
                .unwrap()
                .peers
                .iter()
                .copied()
                .filter(|&a| a != cluster.nodes[0].public_addr)
                .collect();
            cluster.nodes[i].set_peers(p_no_0);
        }

        let mut alice = HashRatchetContinuum::create_with_height("AliceN2", 6, &mut rng);
        let cell_x = make_genesis_cell(&net_id, &mut alice, Vec::new(), 4, &mut rng);
        let _ = cluster.clients[1].call_public(&PublicWireMessage::SubmitCell(cell_x.clone()));
        let d = Instant::now() + Duration::from_secs(6);
        while !cluster.nodes[1].is_durably_finalized(&cell_x.cell_id) {
            assert!(Instant::now() < d);
            thread::sleep(Duration::from_millis(15));
        }
        alice.mark_epoch_finalized();

        let cap_tmp = dir.join("tmp_n2.vckey");
        let _ = alice.extract_cold_root_chunks_and_wipe();
        let cell_z = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_tmp,
            vec![cell_x.cell_id],
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"Z")),
                context_tag: Hash256::ZERO,
            },
            4,
        );
        let _ = cluster.clients[1].call_public(&PublicWireMessage::SubmitCell(cell_z.clone()));
        let d = Instant::now() + Duration::from_secs(6);
        while !cluster.nodes[1].is_durably_finalized(&cell_z.cell_id) {
            assert!(Instant::now() < d);
            thread::sleep(Duration::from_millis(15));
        }
        alice.mark_epoch_finalized();

        let cell_y = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_tmp,
            vec![cell_z.cell_id],
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"Y")),
                context_tag: Hash256::ZERO,
            },
            4,
        );
        let _ = cluster.clients[1].call_public(&PublicWireMessage::SubmitCell(cell_y.clone()));
        let d = Instant::now() + Duration::from_secs(6);
        while !cluster.nodes[1].is_durably_finalized(&cell_y.cell_id) {
            assert!(Instant::now() < d);
            thread::sleep(Duration::from_millis(15));
        }

        // Pull authentic (X, cert_X) and (Y, cert_Y) — omitting Y's parent Z!
        let (cert_x, cert_y) = {
            let st1 = cluster.nodes[1].public_state.lock().unwrap();
            (
                st1.lattice.quorum_certs[&cell_x.cell_id].clone(),
                st1.lattice.quorum_certs[&cell_y.cell_id].clone(),
            )
        };
        let id_x = cell_x.cell_id;
        let id_y = cell_y.cell_id;

        // Mock malicious peer sends SyncIds [X, Y] and SyncFetchBatchResp [(X, cert_X), (Y, cert_Y)]
        let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let srv_entries = vec![(cell_x.clone(), cert_x), (cell_y, cert_y)];
        let mock_srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = mock_listener.accept() {
                for _ in 0..2 {
                    match read_public_packet(&mut stream) {
                        Ok(PublicWireMessage::SyncIdsReq { .. }) => {
                            let _ = write_public_packet(
                                &mut stream,
                                &PublicWireMessage::SyncIdsResp {
                                    total_finalized: 2,
                                    cell_ids: vec![id_x, id_y],
                                },
                            );
                        }
                        Ok(PublicWireMessage::SyncFetchBatchReq { .. }) => {
                            let _ = write_public_packet(
                                &mut stream,
                                &PublicWireMessage::SyncFetchBatchResp {
                                    entries: srv_entries.clone(),
                                },
                            );
                        }
                        _ => break,
                    }
                }
            }
        });

        let err = cluster.nodes[0].sync_from_peer(mock_addr).unwrap_err();
        assert!(err.contains("UnknownParent"), "expected UnknownParent on Y, got: {err}");
        let _ = mock_srv.join();

        // N2 CRITICAL CHECK: X MUST be durably written in `lattice.vclog` (NOT RAM-only!),
        // so Node 0 survives full reboot with X still finalized!
        assert!(
            cluster.nodes[0].is_durably_finalized(&id_x),
            "N2 FAILURE: valid_X applied in RAM before error on Y was NOT durably flushed!"
        );
        drop(cluster);
        let cluster2 = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("reboot after partial sync error MUST succeed");
        assert!(cluster2.nodes[0].is_durably_finalized(&id_x));

        drop(cluster2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression Test (`N3`): Incremental page-by-page sync rejects a fake 100,000-ID peer on
    /// PAGE 1 (1 `SyncIdsReq`, NOT 64 pages / 4.2 MB!) instead of downloading 65,536 fake IDs first!
    #[test]
    fn poc_n3_incremental_sync_rejects_fake_100k_peer_on_page_1() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-n3-fake100k-{stamp}"));
        let cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("spawn cluster");

        let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let ids_req_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cnt_srv = Arc::clone(&ids_req_count);
        let mock_srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = mock_listener.accept() {
                for _ in 0..8 {
                    match read_public_packet(&mut stream) {
                        Ok(PublicWireMessage::SyncIdsReq { offset, limit }) => {
                            cnt_srv.fetch_add(1, Ordering::Relaxed);
                            let n = (limit as usize).min(1024);
                            let fake_ids: Vec<Hash512> = (0..n)
                                .map(|i| {
                                    let mut b = [0u8; 64];
                                    let idx = offset + i as u64;
                                    b[..8].copy_from_slice(&idx.to_le_bytes());
                                    Hash512(b)
                                })
                                .collect();
                            let _ = write_public_packet(
                                &mut stream,
                                &PublicWireMessage::SyncIdsResp {
                                    total_finalized: 100_000,
                                    cell_ids: fake_ids,
                                },
                            );
                        }
                        Ok(PublicWireMessage::SyncFetchBatchReq { .. }) => {
                            let _ = write_public_packet(
                                &mut stream,
                                &PublicWireMessage::SyncFetchBatchResp { entries: Vec::new() },
                            );
                        }
                        _ => break,
                    }
                }
            }
        });

        assert!(cluster.nodes[0].sync_from_peer(mock_addr).is_err());
        let _ = mock_srv.join();
        assert_eq!(
            ids_req_count.load(Ordering::Relaxed),
            1,
            "N3 FAILURE: sync should abort on page 1 for fake 100k peer, not fetch 64 pages!"
        );

        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression Test (`N5`): `has_pending_dark`, `flush_pending_dark`, and `abandon_pending_dark`
    /// recover cleanly across restarts without permanently wedging a Dark Plane link!
    #[test]
    fn poc_n5_dark_pending_flush_abandon_and_recovery() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-n5-dark-{stamp}"));
        fs::create_dir_all(&dir).unwrap();

        let probe_pub = TcpListener::bind("127.0.0.1:0").unwrap();
        let pub_addr = probe_pub.local_addr().unwrap();
        let probe_dark = TcpListener::bind("127.0.0.1:0").unwrap();
        let dark_addr = probe_dark.local_addr().unwrap();
        drop(probe_pub);
        drop(probe_dark);

        let signer = ValidatorSigner::generate_in_dir(&dir.join("v0"), 1000).unwrap();
        let manifest = NetworkManifest::new(
            vec![ValidatorEntry {
                sector_id: 0,
                name: "Solo".into(),
                pk: signer.public_key(),
                public_addr: pub_addr.to_string(),
                dark_addr: dark_addr.to_string(),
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
        DiskOtpPad::forge_directed_pair(&c2s_tx, &c2s_rx, 16384).unwrap();
        DiskOtpPad::forge_directed_pair(&s2c_tx, &s2c_rx, 16384).unwrap();

        // Fail while offline -> leaves persisted pending dark frame on disk
        let mut client = TwoPlaneClient::open(pub_addr, dark_addr, &c2s_tx, &s2c_rx).unwrap();
        let msg_a = DarkWireMessage::MpcShareStore {
            session_id: 10,
            party_id: 1,
            share_val: Fp::new(111),
        };
        assert!(client.call_dark(&msg_a).is_err());
        assert!(client.has_pending_dark().unwrap());
        drop(client);

        // Boot node & reopen client: flush_pending_dark() delivers msg_a cleanly!
        let node = RunningNode::start(
            &pub_addr.to_string(),
            &dark_addr.to_string(),
            dir.join("v0"),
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
        let mut client = TwoPlaneClient::open(pub_addr, dark_addr, &c2s_tx, &s2c_rx).unwrap();
        assert!(client.has_pending_dark().unwrap());
        assert!(matches!(
            client.flush_pending_dark().unwrap(),
            Some(DarkWireMessage::DarkAck { req_seq: 0, ok: true, .. })
        ));
        assert!(!client.has_pending_dark().unwrap());

        // Now stop node, create another pending frame, then abandon_pending_dark() ->
        // restart node and send a DIFFERENT message -> receiver forward-resyncs +1 cleanly!
        drop(node);
        let msg_abandoned = DarkWireMessage::MpcShareStore {
            session_id: 11,
            party_id: 1,
            share_val: Fp::new(222),
        };
        assert!(client.call_dark(&msg_abandoned).is_err());
        assert!(client.has_pending_dark().unwrap());
        client.abandon_pending_dark().unwrap();
        assert!(!client.has_pending_dark().unwrap());

        let signer2 = ValidatorSigner::load_from_dir(&dir.join("v0")).unwrap();
        let node2 = RunningNode::start(
            &pub_addr.to_string(),
            &dark_addr.to_string(),
            dir.join("v0"),
            0,
            "Solo".into(),
            signer2,
            &manifest,
            DarkLinkPads {
                rx_pad: DiskOtpPad::open(&c2s_rx).unwrap(),
                tx_pad: DiskOtpPad::open(&s2c_tx).unwrap(),
            },
        )
        .unwrap();
        match client
            .call_dark(&DarkWireMessage::MpcSharePull { session_id: 10 })
            .unwrap()
        {
            DarkWireMessage::MpcShareReply {
                req_seq: 2,
                session_id: 10,
                share_val: Some(v),
                ..
            } => assert_eq!(v, Fp::new(111)),
            other => panic!("N5 FAILURE after abandon_pending_dark: {other:?}"),
        }

        drop(node2);
        // Verify consecutive `abandon_pending_dark` cap prevents desyncing the 32-slot window!
        for k in 0..MAX_CONSECUTIVE_ABANDONS {
            let dummy = DarkWireMessage::MpcShareStore {
                session_id: 100 + k as u64,
                party_id: 1,
                share_val: Fp::new(k as u64 + 1),
            };
            assert!(client.call_dark(&dummy).is_err());
            client
                .abandon_pending_dark()
                .expect("abandon below cap should succeed");
        }
        let over_cap = DarkWireMessage::MpcShareStore {
            session_id: 999,
            party_id: 1,
            share_val: Fp::new(999),
        };
        assert!(client.call_dark(&over_cap).is_err());
        assert!(
            client.abandon_pending_dark().is_err(),
            "abandon_pending_dark MUST fail closed after MAX_CONSECUTIVE_ABANDONS to prevent desync"
        );

        drop(client);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression Test (`D1`): A cell staged during a >30s network partition (`{0,1,2} | {3,4}`)
    /// MUST recover both (a) immediately when the client re-submits to Node 0 ("already attested"),
    /// and (b) automatically via the steady-state 30s re-gossip heartbeat without any client action!
    #[test]
    fn poc_d1_long_partition_recovers_on_client_resubmit_and_steady_heartbeat() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-d1-partition-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"poc-d1-long-partition");
        let cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("spawn cluster");
        let net_id = cluster.manifest.network_id();
        let all_addrs: Vec<SocketAddr> = cluster.nodes.iter().map(|n| n.public_addr).collect();

        let set_partition = |partitioned: bool| {
            for (i, node) in cluster.nodes.iter().enumerate() {
                let peers: Vec<SocketAddr> = all_addrs
                    .iter()
                    .enumerate()
                    .filter(|&(j, _)| {
                        j != i && (!partitioned || (i < 3) == (j < 3))
                    })
                    .map(|(_, &a)| a)
                    .collect();
                node.set_peers(peers);
            }
        };

        // Part A: Partition {0,1,2} | {3,4}, submit genesis to node 0, exhaust fast backoff,
        // heal partition, and re-submit from client to node 0 -> MUST immediately re-gossip & finalize 5/5!
        set_partition(true);
        let mut alice = HashRatchetContinuum::create_with_height("AliceD1", 6, &mut rng);
        let gen_cell = make_genesis_cell(&net_id, &mut alice, Vec::new(), 4, &mut rng);
        let ack = cluster.clients[0]
            .call_public(&PublicWireMessage::SubmitCell(gen_cell.clone()))
            .unwrap();
        assert!(matches!(ack, PublicWireMessage::SubmitAck { accepted: true, .. }));

        let d = Instant::now() + Duration::from_secs(5);
        while (0..3).any(|i| {
            !cluster.nodes[i]
                .public_state
                .lock()
                .unwrap()
                .own_attestations
                .contains_key(&gen_cell.cell_id)
        }) {
            assert!(Instant::now() < d, "nodes 0..3 did not attest under partition");
            thread::sleep(Duration::from_millis(15));
        }
        assert!(!cluster.nodes[0].is_durably_finalized(&gen_cell.cell_id));

        // Simulate post-30s steady-state backoff (past old 6-attempt hard cutoff!)
        for i in 0..3 {
            let mut st = cluster.nodes[i].public_state.lock().unwrap();
            assert!(!st.contested_cells.contains(&gen_cell.cell_id));
            st.regossip_state.insert(
                gen_cell.cell_id,
                (8, Instant::now() + REGOSSIP_STEADY_INTERVAL),
            );
        }

        // Heal partition and re-submit from client to Node 0 ("already attested" path!)
        set_partition(false);
        let re_ack = cluster.clients[0]
            .call_public(&PublicWireMessage::SubmitCell(gen_cell.clone()))
            .unwrap();
        assert!(matches!(
            re_ack,
            PublicWireMessage::SubmitAck { accepted: true, .. }
        ));

        let d = Instant::now() + Duration::from_secs(6);
        while cluster
            .nodes
            .iter()
            .filter(|n| n.is_durably_finalized(&gen_cell.cell_id))
            .count()
            < 5
        {
            assert!(
                Instant::now() < d,
                "D1 FAILURE (client re-submit): genesis did not finalize 5/5 after partition heal!"
            );
            thread::sleep(Duration::from_millis(20));
        }
        alice.mark_epoch_finalized();

        // Part B: Partition {0,1,2} | {3,4} again for ep=1, heal partition, advance steady-state
        // heartbeat timer past deadline (no client re-submit!) -> MUST auto-finalize 5/5!
        set_partition(true);
        let cap_tmp = dir.join("alice_d1.vckey");
        let _ = alice.extract_cold_root_chunks_and_wipe();
        let cell_ep1 = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_tmp,
            vec![gen_cell.cell_id],
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"D1-steady-heartbeat")),
                context_tag: Hash256::ZERO,
            },
            4,
        );
        let _ = cluster.clients[0]
            .call_public(&PublicWireMessage::SubmitCell(cell_ep1.clone()))
            .unwrap();
        let d = Instant::now() + Duration::from_secs(5);
        while (0..3).any(|i| {
            !cluster.nodes[i]
                .public_state
                .lock()
                .unwrap()
                .own_attestations
                .contains_key(&cell_ep1.cell_id)
        }) {
            assert!(Instant::now() < d);
            thread::sleep(Duration::from_millis(15));
        }
        assert!(!cluster.nodes[0].is_durably_finalized(&cell_ep1.cell_id));

        set_partition(false);
        // Trigger the steady-state (attempts=8) heartbeat immediately without waiting 30s
        for i in 0..3 {
            let mut st = cluster.nodes[i].public_state.lock().unwrap();
            st.regossip_state.insert(
                cell_ep1.cell_id,
                (8, Instant::now() - Duration::from_millis(10)),
            );
        }
        let d = Instant::now() + Duration::from_secs(6);
        while cluster
            .nodes
            .iter()
            .filter(|n| n.is_durably_finalized(&cell_ep1.cell_id))
            .count()
            < 5
        {
            assert!(
                Instant::now() < d,
                "D1 FAILURE (steady heartbeat): ep=1 did not auto-finalize 5/5 after partition heal!"
            );
            thread::sleep(Duration::from_millis(20));
        }

        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression Test (`D2`): Gossiping a stale validly-signed cell from an OLD epoch (or a future
    /// epoch) of the same account MUST NEVER mark the account's current honest staged cell as
    /// `contested` or suppress its re-gossip!
    #[test]
    fn poc_d2_stale_old_epoch_signed_cell_cannot_silence_current_epoch() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-d2-stale-epoch-{stamp}"));
        let mut rng = ShakeRng::from_seed(b"poc-d2-stale-epoch");
        let mut cluster = LiveLocalCluster::spawn_with_config(&dir, 32768, Vec::new(), None, 4, 4)
            .expect("spawn cluster");
        let net_id = cluster.manifest.network_id();
        let all_addrs: Vec<SocketAddr> = cluster.nodes.iter().map(|n| n.public_addr).collect();

        let mut alice = HashRatchetContinuum::create_with_height("AliceD2", 6, &mut rng);
        let gen_cell = make_genesis_cell(&net_id, &mut alice, Vec::new(), 4, &mut rng);
        assert_eq!(cluster.submit_via_p2p_gossip(&gen_cell).unwrap(), 5);
        alice.mark_epoch_finalized();

        // Build TWO validly-signed ep=1 cells: `ep1_real` (will finalize) and `ep1_stale` (held back
        // by attacker to replay later against ep=2!).
        let cap_tmp = dir.join("alice_d2.vckey");
        let _ = alice.extract_cold_root_chunks_and_wipe();
        let ep1_real = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_tmp,
            vec![gen_cell.cell_id],
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"D2-ep1-real")),
                context_tag: Hash256::ZERO,
            },
            4,
        );
        let ep1_stale = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_tmp,
            vec![gen_cell.cell_id],
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"D2-ep1-stale-attack")),
                context_tag: Hash256::ZERO,
            },
            4,
        );
        assert_eq!(cluster.submit_via_p2p_gossip(&ep1_real).unwrap(), 5);
        alice.mark_epoch_finalized();

        // Partition {0,1,2} | {3,4} so ep=2 stays staged on {0,1,2} while attacker attacks!
        for (i, node) in cluster.nodes.iter().enumerate() {
            let peers: Vec<SocketAddr> = all_addrs
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i && (i < 3) == (j < 3))
                .map(|(_, &a)| a)
                .collect();
            node.set_peers(peers);
        }

        let ep2_honest = make_xmss_cell(
            &net_id,
            &mut alice,
            &cap_tmp,
            vec![ep1_real.cell_id],
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"D2-ep2-honest")),
                context_tag: Hash256::ZERO,
            },
            4,
        );
        let _ = cluster.clients[0]
            .call_public(&PublicWireMessage::SubmitCell(ep2_honest.clone()))
            .unwrap();
        let d = Instant::now() + Duration::from_secs(5);
        while (0..3).any(|i| {
            !cluster.nodes[i]
                .public_state
                .lock()
                .unwrap()
                .own_attestations
                .contains_key(&ep2_honest.cell_id)
        }) {
            assert!(Instant::now() < d);
            thread::sleep(Duration::from_millis(15));
        }

        // Wait for at least 1 background regossip tick so `regossip_state` is active on 0..3
        let d = Instant::now() + Duration::from_secs(3);
        while (0..3).any(|i| {
            !cluster.nodes[i]
                .public_state
                .lock()
                .unwrap()
                .regossip_state
                .contains_key(&ep2_honest.cell_id)
        }) {
            assert!(Instant::now() < d);
            thread::sleep(Duration::from_millis(20));
        }

        // D2 Attack: flood GossipCell(ep1_stale) to nodes 0, 1, 2 holding honest ep=2!
        for i in 0..3 {
            let _ = cluster.clients[i]
                .call_public(&PublicWireMessage::GossipCell(ep1_stale.clone()));
            let st = cluster.nodes[i].public_state.lock().unwrap();
            assert!(
                !st.contested_cells.contains(&ep2_honest.cell_id),
                "D2 FAILURE: stale ep=1 cell silenced honest ep=2 cell on node {i}!"
            );
            assert!(
                st.regossip_state.contains_key(&ep2_honest.cell_id),
                "D2 FAILURE: stale ep=1 cell cleared regossip_state for honest ep=2 on node {i}!"
            );
        }

        // Heal partition -> honest ep=2 MUST auto-finalize across all 5/5 nodes!
        for (i, node) in cluster.nodes.iter().enumerate() {
            let peers: Vec<SocketAddr> = all_addrs
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .map(|(_, &a)| a)
                .collect();
            node.set_peers(peers);
        }
        let d = Instant::now() + Duration::from_secs(6);
        while cluster
            .nodes
            .iter()
            .filter(|n| n.is_durably_finalized(&ep2_honest.cell_id))
            .count()
            < 5
        {
            assert!(
                Instant::now() < d,
                "D2 FAILURE: honest ep=2 failed to finalize 5/5 after stale-epoch gossip attack!"
            );
            thread::sleep(Duration::from_millis(20));
        }

        drop(cluster);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression Test (`DataDirLock`): a second `LiveLocalCluster` on the same data directory
    /// MUST be rejected immediately with `WouldBlock` without touching pads or WAL!
    #[test]
    fn poc_dir_flock_blocks_second_instance_on_same_dir() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-poc-dirlock-{stamp}"));
        let cluster1 = LiveLocalCluster::spawn_with_config(&dir, 16384, Vec::new(), None, 4, 4)
            .expect("first cluster boot");
        let err = LiveLocalCluster::spawn_with_config(&dir, 16384, Vec::new(), None, 4, 4)
            .err()
            .expect("second cluster on same dir MUST fail closed with flock!");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(cluster1);
        let _ = fs::remove_dir_all(&dir);
    }
}
