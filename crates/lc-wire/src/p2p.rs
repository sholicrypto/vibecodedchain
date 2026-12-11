//! Autonomous Two-Plane P2P Gossip & Quorum-Certified Sync v0.4!
//!
//! Plane 1 (Public Minicrypt Port — 0 OTP burned!):
//!   - Client submits a `CausalCell` to ANY SINGLE NODE!
//!   - That node validates (`SHAKE256` anti-spam + `WOTS+` + `STARK`/`NoteTransfer`/`BlindSeal`),
//!     stages it WITHOUT mutating finalized state (Equivocation Lock!), signs its SPHINCS+
//!     `SectorAttestation`, and autonomously GOSSIPS `GossipCell` + `GossipAttestation` across
//!     the TCP peer mesh (always releasing `Mutex` before I/O — zero deadlocks!).
//!   - Once `>= 4/5` distinct valid SPHINCS+ attestations arrive, each node forms a persistent
//!     `QuorumCert`, commits the state transition atomically, and persists `(cell, cert)` to disk!
//!   - New/restarted nodes catch up trustlessly via paginated `SyncReq`/`SyncResp` verifying every
//!     cell AND its 4/5 SPHINCS+ `QuorumCert`!
//!
//! Plane 2 (Dark Fixed 256-Byte OTP Port — MAC-Before-Burn, 0 DPI magic!):
//!   - Strictly reserved for secret IT-MPC shares & dead-drops with Byzantine liar verification.

use crate::codec::{
    DARK_BUCKET_WIRE_LEN, DarkWireMessage, PublicWireMessage, decode_dark_bucket,
    decode_public_msg, encode_dark_bucket, encode_public_msg, pack_dark_otp_frame,
    unpack_dark_otp_frame,
};
use crate::store::{DiskOtpPad, LatticeLog};
use lc_lattice::cell::{CausalCell, SectorAttestation};
use lc_lattice::consensus::CausalLattice;
use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::field::Fp;
use lc_minicrypt::keccak::Hash512;
use lc_minicrypt::sphincs::{SphincsParams, SphincsPublicKey, SphincsSecretKey};
use lc_spacetime::mpc::{MpcByzantineError, Share, reconstruct_verified_byzantine};
use lc_spacetime::relativistic::{PlanetarySectors, SpacetimeCoord};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_PUBLIC_FRAME: usize = 2 * 1024 * 1024;

// --- Plane 1: Public Minicrypt TCP framing (0 OTP bytes!) ---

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

pub fn read_public_packet(stream: &mut TcpStream) -> Result<PublicWireMessage, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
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

fn send_public_fire_and_forget(addr: SocketAddr, msg: &PublicWireMessage) {
    if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
        let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        if write_public_packet(&mut s, msg).is_ok() {
            let _ = read_public_packet(&mut s);
        }
    }
}

// --- Plane 2: Dark Fixed 256-Byte OTP + Carter-Wegman TCP framing ---

pub fn write_dark_otp_bucket(
    stream: &mut TcpStream,
    tx_pad: &mut DiskOtpPad,
    msg: &DarkWireMessage,
) -> Result<usize, String> {
    let bucket = encode_dark_bucket(msg).map_err(|e| format!("dark encode: {e:?}"))?;
    let before = tx_pad.burned_bytes();
    let frame = tx_pad
        .encrypt_and_auth(&bucket)
        .map_err(|e| format!("dark OTP encrypt: {e:?}"))?;
    let burned = tx_pad.burned_bytes() - before;
    let wire = pack_dark_otp_frame(&frame);
    stream
        .write_all(&wire)
        .map_err(|e| format!("dark TCP write: {e}"))?;
    stream.flush().map_err(|e| format!("dark TCP flush: {e}"))?;
    Ok(burned)
}

pub fn read_dark_otp_bucket(
    stream: &mut TcpStream,
    rx_pad: &mut DiskOtpPad,
) -> Result<(DarkWireMessage, usize), String> {
    let mut wire = [0u8; DARK_BUCKET_WIRE_LEN];
    stream
        .read_exact(&mut wire)
        .map_err(|e| format!("dark TCP read: {e}"))?;
    let frame = unpack_dark_otp_frame(&wire);
    let before = rx_pad.burned_bytes();
    let plain = rx_pad
        .decrypt_and_verify(&frame)
        .map_err(|e| format!("dark OTP auth FAILED (0 bytes burned on forgery): {e:?}"))?;
    let burned = rx_pad.burned_bytes() - before;
    let msg = decode_dark_bucket(&plain).map_err(|e| format!("dark decode: {e:?}"))?;
    Ok((msg, burned))
}

pub struct DarkLinkPads {
    pub rx_pad: DiskOtpPad,
    pub tx_pad: DiskOtpPad,
}

/// Outbound gossip batch collected under lock and dispatched AFTER releasing `Mutex<NodeState>`!
struct GossipOutbox {
    peers: Vec<SocketAddr>,
    msgs: Vec<PublicWireMessage>,
}

pub struct NodeState {
    pub sector_id: u16,
    pub sector_name: String,
    pub base_coord: SpacetimeCoord,
    pub sphincs_sk: SphincsSecretKey,
    pub lattice: CausalLattice,
    pub log: LatticeLog,
    pub peers: Vec<SocketAddr>,
    /// Tracks which cells we already signed & gossiped (prevents gossip loops!).
    pub gossiped_cells: HashSet<Hash512>,
    /// Tracks `(cell_id, sector_id)` attestations already seen (prevents attestation loops!).
    pub seen_atts: HashSet<(Hash512, u16)>,
    pub dark_pads: DarkLinkPads,
    pub my_mpc_shares: HashMap<u64, Share>,
    pub dead_drops: HashMap<u64, Vec<u8>>,
    pub rng: ShakeRng,
}

impl NodeState {
    fn sign_attestation(&mut self, cell: &CausalCell) -> SectorAttestation {
        let light_ns = cell.origin.light_travel_time_ns(&self.base_coord);
        let attested_at = self.base_coord.at_time(cell.origin.t_ns + light_ns + 500_000.0);
        let mut msg = Vec::new();
        msg.extend_from_slice(b"VC-SECTOR-ATTEST");
        msg.extend_from_slice(&self.sector_id.to_le_bytes());
        msg.extend_from_slice(&cell.cell_id.0);
        msg.extend_from_slice(&attested_at.to_bytes());
        let sphincs_sig = self.sphincs_sk.sign(&msg, &mut self.rng);
        SectorAttestation {
            sector_id: self.sector_id,
            cell_id: cell.cell_id,
            attested_at,
            sphincs_sig,
        }
    }

    fn persist_if_newly_finalized(&mut self, cell_id: Hash512) {
        if let (Some(cell), Some(cert)) = (
            self.lattice.cells.get(&cell_id),
            self.lattice.quorum_certs.get(&cell_id),
        ) {
            let _ = self.log.append_finalized(cell, cert);
        }
    }

    fn handle_public(&mut self, req: PublicWireMessage) -> (PublicWireMessage, Option<GossipOutbox>) {
        let is_client_submit = matches!(req, PublicWireMessage::SubmitCell(_));
        match req {
            PublicWireMessage::StatusReq => (
                PublicWireMessage::StatusResp {
                    sector_id: self.sector_id,
                    sector_name: self.sector_name.clone(),
                    coord: self.base_coord,
                    cell_count: self.lattice.cells.len() as u64,
                    finalized_count: self.lattice.finalized_cells.len() as u64,
                    frontier: self.lattice.current_frontier(),
                    sector_pk: self.sphincs_sk.public_key(),
                },
                None,
            ),
            PublicWireMessage::SubmitCell(cell) | PublicWireMessage::GossipCell(cell) => {
                let cid = cell.cell_id;
                if self.lattice.is_finalized(&cid) {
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
                        None,
                    );
                }
                let already_gossiped = self.gossiped_cells.contains(&cid);
                match self.lattice.stage_cell(cell.clone()) {
                    Ok(_) => {
                        if already_gossiped {
                            return (
                                PublicWireMessage::SubmitAck {
                                    accepted: true,
                                    reason: "already staged".into(),
                                    attestation: None,
                                },
                                None,
                            );
                        }
                        self.gossiped_cells.insert(cid);
                        let att = self.sign_attestation(&cell);
                        self.seen_atts.insert((cid, att.sector_id));
                        let was_fin = self.lattice.is_finalized(&cid);
                        let _ = self.lattice.record_attestation(&att);
                        if !was_fin && self.lattice.is_finalized(&cid) {
                            self.persist_if_newly_finalized(cid);
                        }

                        // Queue asynchronous gossip of BOTH cell and our SPHINCS+ attestation to all peers!
                        let outbox = if !self.peers.is_empty() {
                            Some(GossipOutbox {
                                peers: self.peers.clone(),
                                msgs: vec![
                                    PublicWireMessage::GossipCell(cell),
                                    PublicWireMessage::GossipAttestation(att.clone()),
                                ],
                            })
                        } else {
                            None
                        };

                        (
                            PublicWireMessage::SubmitAck {
                                accepted: true,
                                reason: "staged & gossiped".into(),
                                attestation: Some(att),
                            },
                            outbox,
                        )
                    }
                    Err(e) => (
                        PublicWireMessage::SubmitAck {
                            accepted: false,
                            reason: format!("{e:?}"),
                            attestation: None,
                        },
                        None,
                    ),
                }
            }
            PublicWireMessage::GossipAttestation(att) => {
                let key = (att.cell_id, att.sector_id);
                if self.seen_atts.contains(&key) {
                    return (
                        PublicWireMessage::SubmitAck {
                            accepted: true,
                            reason: "att seen".into(),
                            attestation: None,
                        },
                        None,
                    );
                }
                let was_fin = self.lattice.is_finalized(&att.cell_id);
                match self.lattice.record_attestation(&att) {
                    Ok(opt_cert) => {
                        self.seen_atts.insert(key);
                        if !was_fin && opt_cert.is_some() {
                            self.persist_if_newly_finalized(att.cell_id);
                        }
                        // Relay novel valid attestation across peer mesh!
                        let outbox = if !self.peers.is_empty() {
                            Some(GossipOutbox {
                                peers: self.peers.clone(),
                                msgs: vec![PublicWireMessage::GossipAttestation(att)],
                            })
                        } else {
                            None
                        };
                        (
                            PublicWireMessage::SubmitAck {
                                accepted: true,
                                reason: "attestation recorded".into(),
                                attestation: None,
                            },
                            outbox,
                        )
                    }
                    Err(e) => (
                        PublicWireMessage::SubmitAck {
                            accepted: false,
                            reason: format!("att rejected: {e:?}"),
                            attestation: None,
                        },
                        None,
                    ),
                }
            }
            PublicWireMessage::SyncReq { known_count } => {
                let start = (known_count as usize).min(self.lattice.cell_order.len());
                let end = (start + 32).min(self.lattice.cell_order.len());
                let entries = self.lattice.cell_order[start..end]
                    .iter()
                    .filter_map(|id| {
                        Some((
                            self.lattice.cells.get(id)?.clone(),
                            self.lattice.quorum_certs.get(id)?.clone(),
                        ))
                    })
                    .collect();
                (PublicWireMessage::SyncResp { entries }, None)
            }
            other => (
                PublicWireMessage::SubmitAck {
                    accepted: false,
                    reason: format!("unexpected public req: {other:?}"),
                    attestation: None,
                },
                None,
            ),
        }
    }

    fn handle_dark(&mut self, req: DarkWireMessage) -> DarkWireMessage {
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

pub struct RunningNode {
    pub sector_id: u16,
    pub sector_name: String,
    pub public_addr: SocketAddr,
    pub dark_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub state: Arc<Mutex<NodeState>>,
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
        base_coord: SpacetimeCoord,
        sphincs_sk: SphincsSecretKey,
        sector_keys: HashMap<u16, SphincsPublicKey>,
        quorum_threshold: usize,
        dark_pads: DarkLinkPads,
    ) -> io::Result<Self> {
        fs::create_dir_all(&data_dir)?;
        let log = LatticeLog::open_or_create(data_dir.join("lattice.vclog"))?;
        let mut lattice = CausalLattice::new(sector_keys, quorum_threshold);

        // Trustlessly re-verify EVERY persisted cell AND its 4/5 SPHINCS+ QuorumCert on boot!
        for (cell, cert) in log.load_all()? {
            let _ = lattice.apply_finalized_with_cert(cell, cert);
        }

        let pub_listener = TcpListener::bind(public_bind)?;
        pub_listener.set_nonblocking(true)?;
        let public_addr = pub_listener.local_addr()?;

        let dark_listener = TcpListener::bind(dark_bind)?;
        dark_listener.set_nonblocking(true)?;
        let dark_addr = dark_listener.local_addr()?;

        let state = Arc::new(Mutex::new(NodeState {
            sector_id,
            sector_name: sector_name.clone(),
            base_coord,
            sphincs_sk,
            lattice,
            log,
            peers: Vec::new(),
            gossiped_cells: HashSet::new(),
            seen_atts: HashSet::new(),
            dark_pads,
            my_mpc_shares: HashMap::new(),
            dead_drops: HashMap::new(),
            rng: ShakeRng::from_os(),
        }));

        let shutdown = Arc::new(AtomicBool::new(false));

        let st1 = Arc::clone(&state);
        let sh1 = Arc::clone(&shutdown);
        let pub_handle = thread::spawn(move || {
            while !sh1.load(Ordering::Relaxed) {
                match pub_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
                        if let Ok(req) = read_public_packet(&mut stream) {
                            // CRITICAL: release Mutex BEFORE any outbound TCP gossip!
                            let (resp, outbox) = {
                                let mut guard = st1.lock().unwrap();
                                guard.handle_public(req)
                            };
                            let _ = write_public_packet(&mut stream, &resp);
                            drop(stream);

                            if let Some(ob) = outbox {
                                // Async fan-out thread so peer gossip never blocks incoming accept!
                                thread::spawn(move || {
                                    for peer in ob.peers {
                                        for m in &ob.msgs {
                                            send_public_fire_and_forget(peer, m);
                                        }
                                    }
                                });
                            }
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(3));
                    }
                    Err(_) => break,
                }
            }
        });

        let st2 = Arc::clone(&state);
        let sh2 = Arc::clone(&shutdown);
        let dark_handle = thread::spawn(move || {
            while !sh2.load(Ordering::Relaxed) {
                match dark_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
                        let mut guard = st2.lock().unwrap();
                        if let Ok((req, _)) =
                            read_dark_otp_bucket(&mut stream, &mut guard.dark_pads.rx_pad)
                        {
                            let resp = guard.handle_dark(req);
                            let _ = write_dark_otp_bucket(
                                &mut stream,
                                &mut guard.dark_pads.tx_pad,
                                &resp,
                            );
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(3));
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
            state,
            shutdown,
            pub_handle: Some(pub_handle),
            dark_handle: Some(dark_handle),
        })
    }

    pub fn set_peers(&self, peers: Vec<SocketAddr>) {
        self.state.lock().unwrap().peers = peers;
    }

    /// Trustlessly catches up this node from `peer_addr` over Plane 1 by verifying every
    /// `(CausalCell, QuorumCert)` pair!
    pub fn sync_from_peer(&self, peer_addr: SocketAddr) -> Result<usize, String> {
        let mut synced = 0usize;
        loop {
            let known = self.state.lock().unwrap().lattice.cell_order.len() as u64;
            let mut stream = TcpStream::connect_timeout(&peer_addr, Duration::from_secs(3))
                .map_err(|e| format!("sync connect {peer_addr}: {e}"))?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            write_public_packet(&mut stream, &PublicWireMessage::SyncReq { known_count: known })?;
            match read_public_packet(&mut stream)? {
                PublicWireMessage::SyncResp { entries } => {
                    if entries.is_empty() {
                        break;
                    }
                    let mut g = self.state.lock().unwrap();
                    for (cell, cert) in entries {
                        g.lattice
                            .apply_finalized_with_cert(cell.clone(), cert.clone())
                            .map_err(|e| format!("sync cert verify failed: {e:?}"))?;
                        let _ = g.log.append_finalized(&cell, &cert);
                        synced += 1;
                    }
                }
                other => return Err(format!("unexpected sync reply: {other:?}")),
            }
        }
        Ok(synced)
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

    pub fn call_dark(&mut self, msg: &DarkWireMessage) -> Result<DarkWireMessage, String> {
        let mut stream = TcpStream::connect_timeout(&self.dark_addr, Duration::from_secs(3))
            .map_err(|e| format!("dark TCP connect {}: {e}", self.dark_addr))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
        let b_tx = write_dark_otp_bucket(&mut stream, &mut self.tx_pad, msg)?;
        let (reply, b_rx) = read_dark_otp_bucket(&mut stream, &mut self.rx_pad)?;
        self.total_dark_otp_burned += b_tx + b_rx;
        Ok(reply)
    }
}

/// Real 5-Node Sovereign P2P Mesh where nodes autonomously gossip cells & SPHINCS+ attestations!
pub struct LiveLocalCluster {
    pub base_dir: PathBuf,
    pub nodes: Vec<RunningNode>,
    pub clients: Vec<TwoPlaneClient>,
    pub sector_keys: HashMap<u16, SphincsPublicKey>,
    pub clock_ns: f64,
}

impl LiveLocalCluster {
    pub fn spawn(base_dir: impl AsRef<Path>, dark_pad_bytes: usize) -> io::Result<Self> {
        let base_dir = base_dir.as_ref().to_path_buf();
        fs::create_dir_all(&base_dir)?;

        let specs = [
            ("Tokyo", PlanetarySectors::tokyo(0.0)),
            ("Frankfurt", PlanetarySectors::frankfurt(0.0)),
            ("São Paulo", PlanetarySectors::sao_paulo(0.0)),
            ("Reykjavik", PlanetarySectors::reykjavik(0.0)),
            ("Singapore", PlanetarySectors::singapore(0.0)),
        ];

        // Load or create independent OS-entropy sector validator keys per cluster directory
        // (persisted per-sector so QuorumCerts re-verify cleanly across cluster reboots!)
        let mut os_rng = ShakeRng::from_os();
        let mut sks = Vec::with_capacity(5);
        let mut sector_keys = HashMap::new();
        for i in 0..5u16 {
            let sk_path = base_dir.join(format!("sector-{i}")).join("validator.vcsec");
            let sk = if sk_path.exists() {
                let raw = fs::read(&sk_path)?;
                SphincsSecretKey::from_seeds(
                    SphincsParams::LIGHTCONE_FAST,
                    raw[0..32].try_into().unwrap(),
                    raw[32..64].try_into().unwrap(),
                    raw[64..96].try_into().unwrap(),
                )
            } else {
                let fresh = SphincsSecretKey::generate(&mut os_rng, SphincsParams::LIGHTCONE_FAST);
                let (s_sk, s_prf, s_pk) = fresh.export_seeds();
                fs::create_dir_all(sk_path.parent().unwrap())?;
                let mut raw = Vec::with_capacity(96);
                raw.extend_from_slice(&s_sk);
                raw.extend_from_slice(&s_prf);
                raw.extend_from_slice(&s_pk);
                fs::write(&sk_path, &raw)?;
                fresh
            };
            sector_keys.insert(i, sk.public_key());
            sks.push(sk);
        }

        let mut nodes = Vec::with_capacity(5);
        let mut clients = Vec::with_capacity(5);

        for (i, ((name, coord), sk)) in specs.into_iter().zip(sks.into_iter()).enumerate() {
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
                name.to_string(),
                coord,
                sk,
                sector_keys.clone(),
                4, // 4-of-5 leaderless QuorumCert finality!
                dark_pads,
            )?;
            let client =
                TwoPlaneClient::open(node.public_addr, node.dark_addr, &c2s_tx, &s2c_rx)?;
            nodes.push(node);
            clients.push(client);
        }

        // Wire ALL 5 live nodes into an autonomous TCP peer-to-peer gossip mesh!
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

        let mut max_t = 1_000_000_000.0f64;
        for n in &nodes {
            let guard = n.state.lock().unwrap();
            for c in guard.lattice.cells.values() {
                if c.origin.t_ns > max_t {
                    max_t = c.origin.t_ns;
                }
            }
        }

        Ok(Self {
            base_dir,
            nodes,
            clients,
            sector_keys,
            clock_ns: max_t + 60_000_000.0,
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
        Err("no reachable sector nodes".into())
    }

    /// Submits a `CausalCell` to JUST ONE ENTRY NODE (default Sector #0)!
    /// The P2P mesh autonomously gossips the cell + SPHINCS+ attestations until `>= 4/5` nodes
    /// collapse it into a persistent `QuorumCert`!
    pub fn submit_via_p2p_gossip(&mut self, cell: &CausalCell) -> Result<usize, String> {
        // Send ONLY to the first reachable node — autonomous P2P gossip does ALL the rest!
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

        // Wait for autonomous TCP P2P gossip to converge `>= 4` nodes to QuorumCert finality!
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let finalized_nodes = self
                .nodes
                .iter()
                .filter(|n| n.state.lock().unwrap().lattice.is_finalized(&cell.cell_id))
                .count();
            if finalized_nodes >= 4 {
                // Give lagging 5th node a brief 25ms grace window to finish gossip if alive
                thread::sleep(Duration::from_millis(25));
                let final_cnt = self
                    .nodes
                    .iter()
                    .filter(|n| n.state.lock().unwrap().lattice.is_finalized(&cell.cell_id))
                    .count();
                self.clock_ns += 60_000_000.0;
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
    use crate::store::{load_hot_continuum_capsule, save_hot_continuum_capsule};
    use lc_lattice::cell::{CausalPayload, DEFAULT_ANTISPAM_BITS, NoteCommitment};
    use lc_lattice::continuum::HashRatchetContinuum;
    use lc_minicrypt::keccak::{Hash256, sha3_512};
    use lc_minicrypt::stark::{ExecutionTrace, TransferWitness, stark_prove};
    use lc_spacetime::mpc::shamir_share;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_stamped_cell(
        c: &mut HashRatchetContinuum,
        past: Vec<Hash512>,
        origin: SpacetimeCoord,
        payload: CausalPayload,
        rng: &mut ShakeRng,
    ) -> CausalCell {
        let pd = payload.digest();
        let cid = c.continuum_id;
        let (ep, wpk, npk, wsig) = c.ratchet_sign_once(rng, |e, cp, np| {
            CausalCell::compute_signing_digest(&past, &origin, &cid, e, &cp, &np, &pd)
        });
        let dig = CausalCell::compute_signing_digest(&past, &origin, &cid, ep, &wpk, &npk, &pd);
        let mut cell = CausalCell {
            cell_id: CausalCell::compute_cell_id(&dig, &wsig),
            past_cone: past,
            origin,
            continuum_id: cid,
            epoch: ep,
            wots_pk: wpk,
            next_wots_pk: npk,
            payload,
            ratchet_sig: wsig,
            spam_nonce: 0,
        };
        cell.stamp_antispam(DEFAULT_ANTISPAM_BITS);
        cell
    }

    #[test]
    fn v04_single_entry_p2p_gossip_quorum_cert_sync_note_transfer_and_byzantine_mpc() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vc-v4-gossip-{stamp}"));

        let mut cluster = LiveLocalCluster::spawn(&dir, 64 * 1024).unwrap();
        let mut rng = ShakeRng::from_os();
        let mut alice = HashRatchetContinuum::create("Alice-v4", &mut rng);

        // 1. Register Genesis -> sent ONLY to Node #0! Autonomous TCP gossip finalizes all 5 nodes!
        let f0 = cluster.fetch_frontier().unwrap();
        let auth = CausalCell::cold_root_message(&alice.continuum_id, 0, &alice.active_wots_pk);
        let sig = alice.sign_cold_root(&auth, &mut rng);
        let spk = alice.sphincs_pk();
        let _cold = alice.extract_cold_root_chunks_and_wipe().unwrap();
        assert!(!alice.has_hot_cold_root());

        let gen_cell = make_stamped_cell(
            &mut alice,
            f0,
            PlanetarySectors::frankfurt(cluster.clock_ns),
            CausalPayload::ContinuumGenesis {
                label: "Alice-v4".into(),
                sphincs_pk: spk,
                sphincs_sig: sig,
            },
            &mut rng,
        );
        let cap_path = dir.join("hot.vckey");
        save_hot_continuum_capsule(&cap_path, &alice).unwrap();
        assert_eq!(load_hot_continuum_capsule(&cap_path).unwrap().epoch, 1);

        let fin_cnt = cluster.submit_via_p2p_gossip(&gen_cell).unwrap();
        assert!(fin_cnt >= 4);
        assert_eq!(
            cluster.clients.iter().map(|c| c.total_dark_otp_burned).sum::<usize>(),
            0,
            "Plane-1 gossip MUST consume 0 OTP bytes!"
        );

        // 2. Mint + Transfer a 100k-scale Post-Quantum Note via single-entry P2P gossip!
        let salt1 = rng.random_array::<32>();
        let note1 = NoteCommitment::create(&alice.continuum_id, 5000, &salt1);
        let f1 = cluster.fetch_frontier().unwrap();
        let mint_cell = make_stamped_cell(
            &mut alice,
            f1,
            PlanetarySectors::tokyo(cluster.clock_ns),
            CausalPayload::NoteMint { output: note1 },
            &mut rng,
        );
        assert!(cluster.submit_via_p2p_gossip(&mint_cell).unwrap() >= 4);

        let salt2 = rng.random_array::<32>();
        let out_note = NoteCommitment::create(&alice.continuum_id, 5000, &salt2);
        let null1 = NoteCommitment::derive_nullifier(&alice.continuum_id, 5000, &salt1);
        let f2 = cluster.fetch_frontier().unwrap();
        let xfer_cell = make_stamped_cell(
            &mut alice,
            f2,
            PlanetarySectors::reykjavik(cluster.clock_ns),
            CausalPayload::NoteTransfer {
                input_commitment: note1.commitment,
                input_value: 5000,
                input_salt: salt1,
                nullifier: null1,
                outputs: vec![out_note],
            },
            &mut rng,
        );
        assert!(cluster.submit_via_p2p_gossip(&xfer_cell).unwrap() >= 4);

        // 3. Blinded F_p2 ZK-STARK via single-entry P2P gossip (still 0 OTP burned!)
        let trace = ExecutionTrace::build(TransferWitness {
            init_sender: 50_000,
            init_receiver: 10_000,
            amount: 12_345,
            init_acc: Fp::new(999),
        })
        .unwrap();
        let f3 = cluster.fetch_frontier().unwrap();
        let stark_cell = make_stamped_cell(
            &mut alice,
            f3,
            PlanetarySectors::sao_paulo(cluster.clock_ns),
            CausalPayload::StarkPrivateTransition {
                memo: "v4-gossip-zk".into(),
                proof: stark_prove(&trace),
            },
            &mut rng,
        );
        assert!(cluster.submit_via_p2p_gossip(&stark_cell).unwrap() >= 4);
        assert_eq!(
            cluster.clients.iter().map(|c| c.total_dark_otp_burned).sum::<usize>(),
            0
        );

        // 4. Spin up a BRAND-NEW observer node #5 with empty disk -> catch-up sync from Node #0!
        let sync_dir = dir.join("late-joiner");
        let tx_p = sync_dir.join("tx.vcpad");
        let rx_p = sync_dir.join("rx.vcpad");
        DiskOtpPad::forge_directed_pair(&tx_p, &rx_p, 4096).unwrap();
        let late_sk = SphincsSecretKey::generate(&mut rng, SphincsParams::LIGHTCONE_FAST);
        let late_node = RunningNode::start(
            "127.0.0.1:0",
            "127.0.0.1:0",
            sync_dir.clone(),
            99,
            "LateJoiner".into(),
            PlanetarySectors::singapore(0.0),
            late_sk,
            cluster.sector_keys.clone(),
            4,
            DarkLinkPads {
                tx_pad: DiskOtpPad::open(&tx_p).unwrap(),
                rx_pad: DiskOtpPad::open(&rx_p).unwrap(),
            },
        )
        .unwrap();
        let synced = late_node.sync_from_peer(cluster.nodes[0].public_addr).unwrap();
        assert_eq!(synced, 4, "Late-joining node must trustlessly verify all 4 QuorumCerts!");

        // 5. Plane 2 Dark 256B OTP Byzantine IT-MPC!
        let secret = Fp::new(0x0042_CAFE_BEEF);
        let shares = shamir_share(secret, 5, 2, &mut rng);
        assert!(cluster.store_mpc_shares_dark(101, &shares).unwrap() > 0);
        cluster.nodes[3]
            .state
            .lock()
            .unwrap()
            .my_mpc_shares
            .get_mut(&101)
            .unwrap()
            .value += Fp::new(999_999);
        let (rec, liars, _) = cluster.pull_and_verify_mpc_secret(101).unwrap();
        assert_eq!(rec, secret);
        assert_eq!(liars, vec![4]);

        // 6. Kill Node #4 -> single-entry P2P gossip STILL finalizes 4/5!
        cluster.nodes[4].stop();
        let f4 = cluster.fetch_frontier().unwrap();
        let seal = make_stamped_cell(
            &mut alice,
            f4,
            PlanetarySectors::frankfurt(cluster.clock_ns),
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"survives offline peer")),
                context_tag: Hash256::domain(b"T", &[b"ft"]),
            },
            &mut rng,
        );
        assert_eq!(cluster.submit_via_p2p_gossip(&seal).unwrap(), 4);

        drop(late_node);
        drop(cluster);
        // 7. Reboot entire cluster from disk -> QuorumCerts re-verify cleanly!
        let rebooted = LiveLocalCluster::spawn(&dir, 64 * 1024).unwrap();
        assert_eq!(rebooted.nodes[0].state.lock().unwrap().lattice.cells.len(), 5);

        drop(rebooted);
        let _ = fs::remove_dir_all(&dir);
    }
}
