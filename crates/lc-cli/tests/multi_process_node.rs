//! Real Multi-Process OS Integration Test (`K6` + `H4` + `M5` + Dark Plane across OS processes).
//!
//! Exercises:
//! 1. Real `keygen`, `pad forge` (TWO independent directed pairs per node — never two-time pad!),
//!    and `node` child OS processes under a strict BFT `2/2` (`3*2 > 2*2`) manifest.
//! 2. `H4`: Verifies passing both halves of ONE `pad forge` pair into `node` EXITS FATALLY with
//!    `SamePairIdTwoTimePad` on stderr!
//! 3. Live Plane-1 gossip & finality across 2 separate OS processes + real Plane-2 Dark OTP
//!    `MpcShareStore` / `MpcSharePull` across OS processes!
//! 4. Kill & restart BOTH processes: verifies `finalized_count`, `note_state_root`, `validator.vccnt`
//!    (`signed_count > 0`), AND Dark Plane MPC shares all survive reboot!
//! 5. `M5`: Verifies torn WAL tail truncates cleanly on boot, while 1-byte bitflip corruption in
//!    `lattice.vclog` OR `consensus.vcwal` causes FATAL non-zero exit with explicit checksum error!

use lc_lattice::cell::{CausalCell, CausalPayload, NoteOutput};
use lc_lattice::continuum::HashRatchetContinuum;
use lc_lattice::manifest::{MintAuthority, NetworkManifest, ValidatorEntry};
use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::field::Fp;
use lc_minicrypt::keccak::{Hash256, Hash512, sha3_512};
use lc_wire::codec::{DarkWireMessage, PublicWireMessage};
use lc_wire::p2p::{TwoPlaneClient, read_public_packet, write_public_packet};
use lc_wire::store::{
    ConsensusWal, ValidatorSigner, WalRecord, load_hot_continuum_capsule, load_wallet_notes,
    save_hot_continuum_capsule, save_pending_cell, save_wallet_notes,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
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
fn k6_h4_m5_two_real_os_node_processes_dark_plane_restart_and_corrupt_rejection() {
    let bin = env!("CARGO_BIN_EXE_vibecoded-chain");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir: PathBuf = std::env::temp_dir().join(format!("vc-multiproc-v51-{stamp}"));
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

    // 2. Forge TWO independent directed OTP pairs per node (`c2s` and `s2c`) via `pad forge`!
    let n0_c2s_tx = dir.join("n0_c2s_tx.vcpad");
    let n0_c2s_rx = dir.join("n0_c2s_rx.vcpad");
    let n0_s2c_tx = dir.join("n0_s2c_tx.vcpad");
    let n0_s2c_rx = dir.join("n0_s2c_rx.vcpad");
    let n1_c2s_tx = dir.join("n1_c2s_tx.vcpad");
    let n1_c2s_rx = dir.join("n1_c2s_rx.vcpad");
    let n1_s2c_tx = dir.join("n1_s2c_tx.vcpad");
    let n1_s2c_rx = dir.join("n1_s2c_rx.vcpad");
    for (tx, rx) in [
        (&n0_c2s_tx, &n0_c2s_rx),
        (&n0_s2c_tx, &n0_s2c_rx),
        (&n1_c2s_tx, &n1_c2s_rx),
        (&n1_s2c_tx, &n1_s2c_rx),
    ] {
        let st = Command::new(bin)
            .args(["pad", "forge", tx.to_str().unwrap(), rx.to_str().unwrap(), "16"])
            .status()
            .expect("run pad forge");
        assert!(st.success(), "pad forge failed");
    }

    // 3. Build shared 2-of-2 BFT NetworkManifest (`3*2 > 2*2`)
    let s0 = ValidatorSigner::load_from_dir(&n0_dir).unwrap();
    let s1 = ValidatorSigner::load_from_dir(&n1_dir).unwrap();
    let pub0 = pick_free_port();
    let dark0 = pick_free_port();
    let pub1 = pick_free_port();
    let dark1 = pick_free_port();
    let addr0: SocketAddr = format!("127.0.0.1:{pub0}").parse().unwrap();
    let dark_addr0: SocketAddr = format!("127.0.0.1:{dark0}").parse().unwrap();
    let addr1: SocketAddr = format!("127.0.0.1:{pub1}").parse().unwrap();

    let mut rng = ShakeRng::from_seed(b"k6-multiproc-user-v51");
    let mut alice = HashRatchetContinuum::create_with_height("Alice-MP", 5, &mut rng);
    let mut manifest = NetworkManifest::new(
        vec![
            ValidatorEntry {
                sector_id: 0,
                name: "ProcNode-0".into(),
                pk: s0.public_key(),
                public_addr: addr0.to_string(),
                dark_addr: dark_addr0.to_string(),
            },
            ValidatorEntry {
                sector_id: 1,
                name: "ProcNode-1".into(),
                pk: s1.public_key(),
                public_addr: addr1.to_string(),
                dark_addr: format!("127.0.0.1:{dark1}"),
            },
        ],
        2,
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

    // H4 End-to-End OS Check: passing both halves of ONE pad pair MUST exit fatally with SamePairIdTwoTimePad!
    let ttp_out = Command::new(bin)
        .args([
            "node",
            manifest_path.to_str().unwrap(),
            "0",
            &addr0.to_string(),
            &dark_addr0.to_string(),
            n0_dir.to_str().unwrap(),
            n0_c2s_tx.to_str().unwrap(),
            n0_c2s_rx.to_str().unwrap(),
        ])
        .output()
        .expect("spawn two-time-pad check");
    assert!(!ttp_out.status.success(), "H4 FAILURE: node booted with two-time pad pair!");
    let ttp_err = String::from_utf8_lossy(&ttp_out.stderr);
    assert!(
        ttp_err.contains("SamePairIdTwoTimePad"),
        "expected SamePairIdTwoTimePad in stderr, got: {ttp_err}"
    );

    let spawn_nodes = || {
        let c0 = ChildGuard(
            Command::new(bin)
                .args([
                    "node",
                    manifest_path.to_str().unwrap(),
                    "0",
                    &addr0.to_string(),
                    &dark_addr0.to_string(),
                    n0_dir.to_str().unwrap(),
                    n0_s2c_tx.to_str().unwrap(),
                    n0_c2s_rx.to_str().unwrap(),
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
                    n1_s2c_tx.to_str().unwrap(),
                    n1_c2s_rx.to_str().unwrap(),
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

    // 4. Boot both OS processes, finalize 3 Plane-1 cells AND store/pull a real Plane-2 Dark OTP MPC share!
    let expected_root;
    {
        let (_c0, _c1) = spawn_nodes();

        // Real Dark Plane exchange with separate OS process Node #0!
        let mut dark_client0 =
            TwoPlaneClient::open(addr0, dark_addr0, &n0_c2s_tx, &n0_s2c_rx).unwrap();
        match dark_client0
            .call_dark(&DarkWireMessage::MpcShareStore {
                session_id: 777,
                party_id: 1,
                share_val: Fp::new(314_159_265),
            })
            .unwrap()
        {
            DarkWireMessage::DarkAck {
                req_seq: 0,
                ok: true,
                code: 200,
            } => {}
            other => panic!("unexpected OS dark ack: {other:?}"),
        }
        drop(dark_client0);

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

        let deadline = Instant::now() + Duration::from_secs(6);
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

        let deadline = Instant::now() + Duration::from_secs(6);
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

        let deadline = Instant::now() + Duration::from_secs(6);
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
    }

    thread::sleep(Duration::from_millis(100));

    // Verify persistent `validator.vccnt` actually incremented on disk!
    assert!(
        ValidatorSigner::load_from_dir(&n0_dir).unwrap().signed_count() >= 3,
        "validator.vccnt did not persist signed count!"
    );

    // M5: Append 5 torn trailing bytes to Node #0's WAL -> restart MUST safely truncate tail & boot!
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(n0_dir.join("consensus.vcwal"))
            .unwrap();
        f.write_all(&[0x50, 0x00, 0x00, 0x00, 0xDE]).unwrap();
        f.sync_all().unwrap();
    }

    // 5. Restart BOTH OS processes -> verify Plane-1 state AND Plane-2 Dark MPC share survive reboot!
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
        // Pull the persisted Dark Plane MPC share from restarted OS process Node #0!
        let mut dark_client0 =
            TwoPlaneClient::open(addr0, dark_addr0, &n0_c2s_tx, &n0_s2c_rx).unwrap();
        match dark_client0
            .call_dark(&DarkWireMessage::MpcSharePull { session_id: 777 })
            .unwrap()
        {
            DarkWireMessage::MpcShareReply {
                req_seq: 1,
                session_id: 777,
                share_val: Some(v),
                ..
            } => assert_eq!(v, Fp::new(314_159_265)),
            other => panic!("Dark MPC share did not survive OS node reboot: {other:?}"),
        }
    }

    thread::sleep(Duration::from_millis(100));

    // 6. Corrupt 1 byte inside Node #0's `lattice.vclog` -> MUST exit fatally with checksum error!
    let log_path = n0_dir.join("lattice.vclog");
    let orig_log = fs::read(&log_path).unwrap();
    let mut raw_log = orig_log.clone();
    let last = raw_log.len() - 1;
    raw_log[last] ^= 0xFF;
    fs::write(&log_path, &raw_log).unwrap();

    let bad_out = Command::new(bin)
        .args([
            "node",
            manifest_path.to_str().unwrap(),
            "0",
            &addr0.to_string(),
            &dark_addr0.to_string(),
            n0_dir.to_str().unwrap(),
            n0_s2c_tx.to_str().unwrap(),
            n0_c2s_rx.to_str().unwrap(),
        ])
        .output()
        .expect("spawn corrupted node");
    assert!(
        !bad_out.status.success(),
        "node MUST refuse to start on corrupted lattice.vclog!"
    );
    let bad_err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_err.contains("checksum mismatch"),
        "expected checksum mismatch in stderr, got: {bad_err}"
    );

    // 7. Restore `lattice.vclog`, append a real WAL record to `consensus.vcwal`, and flip a BODY
    //    byte (not just magic!) -> MUST exit fatally with `checksum mismatch`!
    fs::write(&log_path, &orig_log).unwrap();
    let wal_path = n0_dir.join("consensus.vcwal");
    let wal = ConsensusWal::open_or_create(&wal_path).unwrap();
    wal.append_and_sync(&WalRecord::CommitFinalized(Hash512([0x42u8; 64])))
        .unwrap();
    let mut raw_wal = fs::read(&wal_path).unwrap();
    let wlast = raw_wal.len() - 1;
    raw_wal[wlast] ^= 0x01;
    fs::write(&wal_path, &raw_wal).unwrap();

    let bad_wal = Command::new(bin)
        .args([
            "node",
            manifest_path.to_str().unwrap(),
            "0",
            &addr0.to_string(),
            &dark_addr0.to_string(),
            n0_dir.to_str().unwrap(),
            n0_s2c_tx.to_str().unwrap(),
            n0_c2s_rx.to_str().unwrap(),
        ])
        .output()
        .expect("spawn corrupted wal node");
    assert!(
        !bad_wal.status.success(),
        "node MUST refuse to start on corrupted consensus.vcwal!"
    );
    let bad_wal_err = String::from_utf8_lossy(&bad_wal.stderr);
    assert!(
        bad_wal_err.contains("checksum mismatch"),
        "expected WAL body checksum mismatch in stderr, got: {bad_wal_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Real CLI End-to-End Integration Test (`W1` + `W4`):
/// 1. `shell` genesis -> backup `operator.vckey` (at `ep=1, tree#0`).
/// 2. Run 2 blind seals (`ep=1`, `ep=2` -> on-chain `expected_epoch = 3`).
/// 3. Restore stale `operator.vckey` backup (rolled back to `ep=1`).
/// 4. Run `[7] -> c` (`ColdRootRecovery`) -> queries live on-chain state (`ep=3, tree#0`),
///    recovers to `ep=4, tree#1`, then blind-seals `ep=4` cleanly!
/// 5. `W4`: Delete `operator.vckey` in existing chain dir -> `shell` refuses with non-zero exit
///    instead of overwriting shares!
#[test]
fn w1_w4_real_cli_backup_restore_cold_recovery_and_missing_key_guard() {
    let bin = env!("CARGO_BIN_EXE_vibecoded-chain");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir: PathBuf = std::env::temp_dir().join(format!("vc-w1-w4-cli-{stamp}"));
    fs::create_dir_all(&dir).unwrap();

    let run_shell = |input: &str| {
        let mut child = Command::new(bin)
            .args(["shell", "--dir", dir.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn vibecoded-chain shell");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().expect("wait shell")
    };

    // 1. Fresh genesis & backup operator.vckey at ep=1
    let out1 = run_shell("0\n");
    assert!(
        out1.status.success(),
        "genesis shell failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let key_path = dir.join("operator.vckey");
    let backup_bytes = fs::read(&key_path).unwrap();

    // 2. Advance chain by 2 blind seals (ep=1 -> ep=2 -> on-chain expected_epoch = 3)
    let out2 = run_shell("1\nt\nseal-one\n1\nt\nseal-two\n0\n");
    assert!(out2.status.success());
    let s2 = String::from_utf8_lossy(&out2.stdout);
    assert_eq!(s2.matches("BLIND-SEALED").count(), 2, "expected 2 blind seals:\n{s2}");

    // 3. Roll back operator.vckey to ep=1 backup!
    fs::write(&key_path, &backup_bytes).unwrap();

    // 4. Boot shell -> warns about stale backup -> [7]->c ColdRootRecovery -> [1] blind seal!
    let out3 = run_shell("7\nc\n1\nt\nafter-backup-recovery\n0\n");
    assert!(
        out3.status.success(),
        "recovery shell failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let s3 = String::from_utf8_lossy(&out3.stdout);
    assert!(
        s3.contains("behind on-chain state"),
        "expected backup warning on startup:\n{s3}"
    );
    assert!(
        s3.contains("COLD ROOT RECOVERY finalized") && s3.contains("ep=4 tree_epoch=1"),
        "W1 FAILURE: ColdRootRecovery after backup restore failed:\n{s3}"
    );
    assert!(
        s3.contains("BLIND-SEALED"),
        "W1 FAILURE: post-recovery blind seal failed:\n{s3}"
    );

    // 5. W4: Remove operator.vckey in existing cluster dir -> MUST refuse cleanly!
    fs::remove_file(&key_path).unwrap();
    let out4 = run_shell("0\n");
    assert!(
        !out4.status.success(),
        "W4 FAILURE: shell created fresh operator in non-empty dir without operator.vckey!"
    );
    let err4 = String::from_utf8_lossy(&out4.stderr);
    assert!(
        err4.contains("missing"),
        "expected missing operator.vckey error, got: {err4}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Real CLI Crash-Point Regression Test:
/// 1. Interrupted very-first launch (`manifest.vcman` + empty `sector-0`, 0 staged/finalized cells,
///    no `operator.vckey`) -> cleans incomplete bootstrap artifacts and initializes cleanly!
/// 2. Phantom note receipt appended to `wallet_notes.vcdb` (simulating crash before pending save) ->
///    automatically pruned on boot so `[2]->t` spends the real live note without `UnknownNoteId`!
/// 3. Invalid `pending_cell.vcbin` persisted on disk (simulating crash between `save_pending_cell`
///    and `dry_run_check_quorum`) -> cleared upon quorum rejection so wallet is NEVER permanently bricked!
#[test]
fn wallet_crash_point_recovery_phantom_note_invalid_pending_and_interrupted_boot() {
    let bin = env!("CARGO_BIN_EXE_vibecoded-chain");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir: PathBuf = std::env::temp_dir().join(format!("vc-wallet-crash-cli-{stamp}"));
    fs::create_dir_all(dir.join("sector-0")).unwrap();
    // Simulate kill -9 mid-first-boot: empty headers only, no operator.vckey!
    fs::write(dir.join("manifest.vcman"), b"incomplete").unwrap();
    fs::write(dir.join("sector-0").join("lattice.vclog"), b"VCLOG005").unwrap();
    fs::write(dir.join("sector-0").join("consensus.vcwal"), b"VCWAL005").unwrap();

    let run_shell = |input: &str| {
        let mut child = Command::new(bin)
            .args(["shell", "--dir", dir.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn vibecoded-chain shell");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().expect("wait shell")
    };

    // 1. Must auto-clean incomplete first boot and mint a live note of value 500!
    let out1 = run_shell("2\nm\n500\n0\n");
    assert!(
        out1.status.success(),
        "interrupted first-boot recovery failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let s1 = String::from_utf8_lossy(&out1.stdout);
    assert!(s1.contains("MINTED Note"), "expected minted note:\n{s1}");

    // 2. Inject a phantom receipt (as if crashed after persisting wallet_notes.vcdb before pending save)
    let notes_path = dir.join("wallet_notes.vcdb");
    let mut notes = load_wallet_notes(&notes_path).unwrap();
    assert_eq!(notes.len(), 1);
    notes.push((Hash512([0xEE; 64]), 777, [0x42; 32]));
    save_wallet_notes(&notes_path, &notes).unwrap();

    // 3. Inject a quorum-rejected invalid pending_cell.vcbin (e.g. bogus SupplyCapExceeded / wrong epoch)
    let mut c = load_hot_continuum_capsule(&dir.join("operator.vckey")).unwrap();
    let manifest_bytes = fs::read(dir.join("manifest.vcman")).unwrap();
    let manifest = NetworkManifest::from_canonical_bytes(&manifest_bytes).unwrap();
    let net_id = manifest.network_id();
    let bad_payload = CausalPayload::NoteMint {
        output: NoteOutput::create(&c.continuum_id, u64::MAX, &[0x11; 32]),
    };
    let leaf = c.reserve_normal_leaf().unwrap();
    save_hot_continuum_capsule(&dir.join("operator.vckey"), &c).unwrap();
    let bad_dig = CausalCell::compute_signing_digest(
        &net_id,
        &[Hash512([0xAA; 64])], // nonexistent parent + over supply cap -> 5/5 dry-run reject!
        &c.continuum_id,
        c.epoch,
        c.tree_epoch,
        leaf,
        &bad_payload.digest(),
    );
    let bad_sig = c.sign_reserved_leaf(leaf, &bad_dig);
    let mut bad_cell = CausalCell {
        network_id: net_id,
        cell_id: CausalCell::compute_cell_id(&bad_dig, &bad_sig),
        past_cone: vec![Hash512([0xAA; 64])],
        continuum_id: c.continuum_id,
        epoch: c.epoch,
        tree_epoch: c.tree_epoch,
        payload: bad_payload,
        account_sig: bad_sig,
        spam_nonce: 0,
    };
    bad_cell.stamp_antispam(manifest.min_antispam_bits);
    save_pending_cell(&dir.join("pending_cell.vcbin"), &bad_cell).unwrap();

    // Boot shell -> must discard invalid pending_cell.vcbin, prune phantom note, transfer real 500 note, and blind-seal!
    let out2 = run_shell("2\nt\n1\nt\nafter-crash-recovery\n0\n");
    assert!(
        out2.status.success(),
        "post-crash recovery shell failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let s2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        s2.contains("Cleared quorum-rejected pending cell"),
        "expected invalid pending cell to be cleared:\n{s2}"
    );
    assert!(
        s2.contains("TRANSFERRED Note"),
        "phantom receipt was not pruned before transfer:\n{s2}"
    );
    assert!(
        s2.contains("BLIND-SEALED"),
        "wallet remained blocked after clearing invalid pending cell:\n{s2}"
    );
    assert!(
        !dir.join("pending_cell.vcbin").exists(),
        "pending_cell.vcbin should be gone after clean seal"
    );

    let _ = fs::remove_dir_all(&dir);
}
