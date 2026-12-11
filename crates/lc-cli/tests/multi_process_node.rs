//! Real Multi-Process OS Integration Test (`K6` acceptance test — Milestone 3).
//!
//! Spawns TWO separate real `vibecoded-chain node` OS child processes with a shared `2/2`
//! `manifest.vcman`, submits cells ONLY to Node #0 over real TCP, verifies both processes
//! autonomously gossip & finalize with identical `note_state_root`, kills & restarts BOTH
//! processes verifying state survives, and confirms corrupt `lattice.vclog` causes fatal exit!

use lc_lattice::cell::{CausalCell, CausalPayload, NoteOutput};
use lc_lattice::continuum::HashRatchetContinuum;
use lc_lattice::manifest::{MintAuthority, NetworkManifest, ValidatorEntry};
use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::keccak::{Hash256, Hash512, sha3_512};
use lc_wire::codec::PublicWireMessage;
use lc_wire::p2p::{read_public_packet, write_public_packet};
use lc_wire::store::ValidatorSigner;
use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

fn call_node(addr: SocketAddr, msg: &PublicWireMessage) -> Result<PublicWireMessage, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
    write_public_packet(&mut stream, msg)?;
    read_public_packet(&mut stream)
}

fn wait_for_node(addr: SocketAddr, timeout: Duration) -> PublicWireMessage {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(resp) = call_node(addr, &PublicWireMessage::StatusReq) {
            return resp;
        }
        assert!(Instant::now() < deadline, "timed out waiting for node {addr}");
        thread::sleep(Duration::from_millis(50));
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn build_cell(
    net_id: &Hash256,
    c: &mut HashRatchetContinuum,
    past: Vec<Hash512>,
    payload: CausalPayload,
    bits: u32,
) -> CausalCell {
    let leaf = c.reserve_normal_leaf().unwrap();
    let dig = CausalCell::compute_signing_digest(
        net_id,
        &past,
        &c.continuum_id,
        c.epoch,
        c.tree_epoch,
        leaf,
        &payload.digest(),
    );
    let sig = c.sign_reserved_leaf(leaf, &dig);
    let mut cell = CausalCell {
        network_id: *net_id,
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
fn k6_two_real_os_node_processes_finalize_survive_restart_and_fail_on_corrupt_log() {
    let bin = env!("CARGO_BIN_EXE_vibecoded-chain");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir: PathBuf = std::env::temp_dir().join(format!("vc-multiproc-{stamp}"));
    let n0_dir = dir.join("node0");
    let n1_dir = dir.join("node1");
    fs::create_dir_all(&n0_dir).unwrap();
    fs::create_dir_all(&n1_dir).unwrap();

    // 1. Generate persistent 0o600 FIPS 205 validator keys via real `vibecoded-chain keygen` CLI!
    for d in [&n0_dir, &n1_dir] {
        let st = Command::new(bin)
            .args(["keygen", d.to_str().unwrap()])
            .status()
            .expect("run keygen");
        assert!(st.success(), "keygen failed");
    }

    // 2. Forge dark OTP pads via real `vibecoded-chain pad forge` CLI!
    let p0_tx = dir.join("p0_tx.vcpad");
    let p0_rx = dir.join("p0_rx.vcpad");
    let p1_tx = dir.join("p1_tx.vcpad");
    let p1_rx = dir.join("p1_rx.vcpad");
    for (tx, rx) in [(&p0_tx, &p0_rx), (&p1_tx, &p1_rx)] {
        let st = Command::new(bin)
            .args(["pad", "forge", tx.to_str().unwrap(), rx.to_str().unwrap(), "16"])
            .status()
            .expect("run pad forge");
        assert!(st.success(), "pad forge failed");
    }

    // 3. Build shared 2-of-2 NetworkManifest (`2*2 > 2`!)
    let s0 = ValidatorSigner::load_from_dir(&n0_dir).unwrap();
    let s1 = ValidatorSigner::load_from_dir(&n1_dir).unwrap();
    let pub0 = pick_free_port();
    let dark0 = pick_free_port();
    let pub1 = pick_free_port();
    let dark1 = pick_free_port();
    let addr0: SocketAddr = format!("127.0.0.1:{pub0}").parse().unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{pub1}").parse().unwrap();

    let mut rng = ShakeRng::from_seed(b"k6-multiproc-user");
    let mut alice = HashRatchetContinuum::create_with_height("Alice-MP", 5, &mut rng);
    let mut manifest = NetworkManifest::new(
        vec![
            ValidatorEntry {
                sector_id: 0,
                name: "ProcNode-0".into(),
                pk: s0.public_key(),
                public_addr: addr0.to_string(),
                dark_addr: format!("127.0.0.1:{dark0}"),
            },
            ValidatorEntry {
                sector_id: 1,
                name: "ProcNode-1".into(),
                pk: s1.public_key(),
                public_addr: addr1.to_string(),
                dark_addr: format!("127.0.0.1:{dark1}"),
            },
        ],
        2, // Strict 2-of-2 quorum across TWO separate OS processes!
        Vec::new(),
        Some(MintAuthority {
            continuum_id: alice.continuum_id,
            max_supply_cap: 10_000,
        }),
    )
    .unwrap();
    manifest.min_antispam_bits = 8;
    manifest.genesis_antispam_bits = 8;
    let net_id = manifest.network_id();
    let manifest_path = dir.join("manifest.vcman");
    fs::write(&manifest_path, manifest.canonical_bytes()).unwrap();

    let spawn_nodes = || {
        let c0 = ChildGuard(
            Command::new(bin)
                .args([
                    "node",
                    manifest_path.to_str().unwrap(),
                    "0",
                    &addr0.to_string(),
                    &format!("127.0.0.1:{dark0}"),
                    n0_dir.to_str().unwrap(),
                    p0_tx.to_str().unwrap(),
                    p0_rx.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn node 0"),
        );
        let c1 = ChildGuard(
            Command::new(bin)
                .args([
                    "node",
                    manifest_path.to_str().unwrap(),
                    "1",
                    &addr1.to_string(),
                    &format!("127.0.0.1:{dark1}"),
                    n1_dir.to_str().unwrap(),
                    p1_tx.to_str().unwrap(),
                    p1_rx.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn node 1"),
        );
        wait_for_node(addr0, Duration::from_secs(5));
        wait_for_node(addr1, Duration::from_secs(5));
        (c0, c1)
    };

    // 4. Boot both OS processes, submit Genesis + Authorized Mint + BlindSeal ONLY to Node #0!
    let expected_root;
    {
        let (_c0, _c1) = spawn_nodes();

        let auth =
            CausalCell::cold_root_message(&net_id, &alice.continuum_id, 0, 0, &alice.active_root);
        let cold_sig = alice.sign_cold_root(&auth, &mut rng);
        let cold_pk = alice.cold_pk();
        let init_root = alice.active_root;
        let gen_cell = build_cell(
            &net_id,
            &mut alice,
            Vec::new(),
            CausalPayload::ContinuumGenesis {
                label: "Alice-MP".into(),
                cold_pk,
                initial_root: init_root,
                cold_sig,
            },
            8,
        );
        match call_node(addr0, &PublicWireMessage::SubmitCell(gen_cell)).unwrap() {
            PublicWireMessage::SubmitAck { accepted: true, .. } => {}
            other => panic!("node 0 rejected genesis: {other:?}"),
        }
        alice.mark_epoch_finalized();

        // Wait until BOTH OS processes finalize cell #1
        let deadline = Instant::now() + Duration::from_secs(5);
        let f1 = loop {
            let r0 = call_node(addr0, &PublicWireMessage::StatusReq).unwrap();
            let r1 = call_node(addr1, &PublicWireMessage::StatusReq).unwrap();
            if let (
                PublicWireMessage::StatusResp { finalized_count: 1, frontier, .. },
                PublicWireMessage::StatusResp { finalized_count: 1, .. },
            ) = (r0, r1)
            {
                break frontier;
            }
            assert!(Instant::now() < deadline, "timeout waiting for 2/2 genesis finality");
            thread::sleep(Duration::from_millis(30));
        };

        // Submit authorized NoteMint (500) to Node #0 ONLY
        let salt = rng.random_array::<32>();
        let mint_out = NoteOutput::create(&alice.continuum_id, 500, &salt);
        let mint_cell = build_cell(
            &net_id,
            &mut alice,
            f1,
            CausalPayload::NoteMint { output: mint_out },
            8,
        );
        match call_node(addr0, &PublicWireMessage::SubmitCell(mint_cell)).unwrap() {
            PublicWireMessage::SubmitAck { accepted: true, .. } => {}
            other => panic!("node 0 rejected mint: {other:?}"),
        }
        alice.mark_epoch_finalized();

        // Submit BlindSeal to Node #1 ONLY (cross-entry!)
        let deadline = Instant::now() + Duration::from_secs(5);
        let f2 = loop {
            let r0 = call_node(addr0, &PublicWireMessage::StatusReq).unwrap();
            let r1 = call_node(addr1, &PublicWireMessage::StatusReq).unwrap();
            if let (
                PublicWireMessage::StatusResp { finalized_count: 2, frontier, .. },
                PublicWireMessage::StatusResp { finalized_count: 2, .. },
            ) = (r0, r1)
            {
                break frontier;
            }
            assert!(Instant::now() < deadline, "timeout waiting for 2/2 mint finality");
            thread::sleep(Duration::from_millis(30));
        };

        let seal_cell = build_cell(
            &net_id,
            &mut alice,
            f2,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"multi-process-seal")),
                context_tag: Hash256::ZERO,
            },
            8,
        );
        match call_node(addr1, &PublicWireMessage::SubmitCell(seal_cell)).unwrap() {
            PublicWireMessage::SubmitAck { accepted: true, .. } => {}
            other => panic!("node 1 rejected seal: {other:?}"),
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        expected_root = loop {
            let r0 = call_node(addr0, &PublicWireMessage::StatusReq).unwrap();
            let r1 = call_node(addr1, &PublicWireMessage::StatusReq).unwrap();
            if let (
                PublicWireMessage::StatusResp {
                    finalized_count: 3,
                    note_state_root: nr0,
                    ..
                },
                PublicWireMessage::StatusResp {
                    finalized_count: 3,
                    note_state_root: nr1,
                    ..
                },
            ) = (r0, r1)
            {
                assert_eq!(nr0, nr1);
                break nr0;
            }
            assert!(Instant::now() < deadline, "timeout waiting for 2/2 seal finality");
            thread::sleep(Duration::from_millis(30));
        };
    } // <-- Both OS processes killed here by ChildGuard!

    thread::sleep(Duration::from_millis(100));

    // 5. Restart BOTH OS processes from disk -> verify 3 finalized cells & identical note_state_root survive!
    {
        let (_c0, _c1) = spawn_nodes();
        for addr in [addr0, addr1] {
            match call_node(addr, &PublicWireMessage::StatusReq).unwrap() {
                PublicWireMessage::StatusResp {
                    finalized_count,
                    note_state_root,
                    network_id,
                    ..
                } => {
                    assert_eq!(network_id, net_id);
                    assert_eq!(finalized_count, 3, "state must survive OS process restart");
                    assert_eq!(note_state_root, expected_root);
                }
                other => panic!("unexpected status after restart: {other:?}"),
            }
        }
    }

    thread::sleep(Duration::from_millis(100));

    // 6. Corrupt 1 byte inside Node #0's `lattice.vclog` -> Node #0 MUST fail fatally (non-zero exit)!
    let log_path = n0_dir.join("lattice.vclog");
    let mut raw_log = fs::read(&log_path).unwrap();
    let last = raw_log.len() - 1;
    raw_log[last] ^= 0xFF;
    fs::write(&log_path, &raw_log).unwrap();

    let bad_status = Command::new(bin)
        .args([
            "node",
            manifest_path.to_str().unwrap(),
            "0",
            &addr0.to_string(),
            &format!("127.0.0.1:{dark0}"),
            n0_dir.to_str().unwrap(),
            p0_tx.to_str().unwrap(),
            p0_rx.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn corrupted node");
    assert!(
        !bad_status.success(),
        "node MUST refuse to start on corrupted lattice.vclog!"
    );

    let _ = fs::remove_dir_all(&dir);
}
