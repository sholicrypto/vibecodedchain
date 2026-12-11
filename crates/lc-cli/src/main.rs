//! Vibecoded Chain v0.4 — 100k-Scale Public Minicrypt P2P Mesh + Sovereign Dark IT-MPC Vault.
//!
//! 0 external crates | 0 browsers | 0 HTTP | 0 JSON | 0 TLS | 0 hot static SPHINCS+ keys!
//!
//! Architecture:
//!   Plane 1 (Public Minicrypt P2P Gossip, 0 OTP burned):
//!     - Client submits to ANY 1 node -> autonomous TCP gossip -> Two-Phase 4/5 SPHINCS+ QuorumCert!
//!     - Gasless SHAKE256 anti-spam stamp (~0.4 ms)
//!     - Blind SHA3-512 Seals + 100k-Scale Note Commitments & Nullifiers + True-ZK F_{p^2} STARKs
//!   Plane 2 (Dark Fixed 256B OTP Buckets, MAC-before-burn, raw OS entropy):
//!     - 5-Node Byzantine-Checked IT-MPC Vault & Cold SPHINCS+ Root Custody
//!   Quarantined `lab`: Honest DI-QKD / Quantum Money / Relativistic physics simulator

use lc_lattice::cell::{
    CausalCell, CausalPayload, DEFAULT_ANTISPAM_BITS, NoteCommitment, verify_antispam,
};
use lc_lattice::consensus::LatticeError;
use lc_lattice::continuum::HashRatchetContinuum;
use lc_lattice::network::PlanetaryConstellation;
use lc_minicrypt::entropy::ShakeRng;
use lc_minicrypt::field::{Fp, lagrange_eval};
use lc_minicrypt::keccak::{Hash256, Hash512, sha3_512, shake256};
use lc_minicrypt::sphincs::{SphincsParams, SphincsSecretKey, sphincs_verify};
use lc_minicrypt::stark::{
    ExecutionTrace, LOG_LDE_LEN, TRACE_LEN, TransferWitness, stark_prove, stark_verify,
};
use lc_minicrypt::wots::{WotsAddress, WotsOneTimeKey, wots_verify};
use lc_quantum::channel::{EprPhysicsChannel, TrojanClassicalBox};
use lc_quantum::diqkd::{DiQkdAbort, DiQkdConfig, run_diqkd_session};
use lc_quantum::otp::{OtpError, OtpTape};
use lc_quantum::qmoney::{attack_buzek_hillery_optimal_clone, attack_intercept_resend_clone};
use lc_spacetime::mpc::{
    OtpMesh, bgw_multiply, construct_consistent_world_for_any_secret, proactive_refresh_shares,
    reconstruct_verified_byzantine, shamir_reconstruct, shamir_share,
};
use lc_spacetime::qvault::{DecentralizedQuantumVault, VaultError};
use lc_spacetime::relativistic::{
    PlanetarySectors, RelativisticCommitTranscript, RelativisticError,
};
use lc_wire::codec::{
    BinReader, BinWriter, CodecError, PublicWireMessage, decode_sphincs_pk, encode_public_msg,
};
use lc_wire::p2p::{DarkLinkPads, LiveLocalCluster, RunningNode};
use lc_wire::store::{DiskOtpPad, load_hot_continuum_capsule, save_hot_continuum_capsule};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn prompt(label: &str) -> String {
    print!("{label}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
    s.trim().to_string()
}

/// Write-ahead signed + SHAKE256 anti-spam stamped cell builder.
fn build_signed_cell_write_ahead(
    continuum: &mut HashRatchetContinuum,
    capsule_path: &Path,
    past_cone: Vec<Hash512>,
    origin: lc_spacetime::relativistic::SpacetimeCoord,
    payload: CausalPayload,
    rng: &mut ShakeRng,
) -> io::Result<CausalCell> {
    let payload_digest = payload.digest();
    let cid = continuum.continuum_id;
    let (epoch, wots_pk, next_wots_pk, ratchet_sig) =
        continuum.ratchet_sign_once(rng, |ep, cur_pk, nxt_pk| {
            CausalCell::compute_signing_digest(
                &past_cone,
                &origin,
                &cid,
                ep,
                &cur_pk,
                &nxt_pk,
                &payload_digest,
            )
        });
    save_hot_continuum_capsule(capsule_path, continuum)?;

    let sig_digest = CausalCell::compute_signing_digest(
        &past_cone,
        &origin,
        &cid,
        epoch,
        &wots_pk,
        &next_wots_pk,
        &payload_digest,
    );
    let mut cell = CausalCell {
        cell_id: CausalCell::compute_cell_id(&sig_digest, &ratchet_sig),
        past_cone,
        origin,
        continuum_id: cid,
        epoch,
        wots_pk,
        next_wots_pk,
        payload,
        ratchet_sig,
        spam_nonce: 0,
    };
    cell.stamp_antispam(DEFAULT_ANTISPAM_BITS);
    Ok(cell)
}

/// v0.4 Interactive Console: Single-Entry Autonomous P2P Gossip + Sovereign Dark IT-MPC Vault.
fn run_sovereign_console(data_dir: &Path) {
    println!("================================================================================");
    println!("  VIBECODED CHAIN v0.4 — P2P MINICRYPT MESH + SOVEREIGN DARK IT-MPC VAULT");
    println!("  Plane 1: Single-Entry P2P Gossip + 4/5 QuorumCert (0 OTP) | Plane 2: Dark 256B OTP");
    println!("  Zero Browser | Zero HTTP | Zero TLS | Zero Gas | Zero Hot SPHINCS+ Keys");
    println!("================================================================================");
    println!("  Booting 5 autonomous P2P TCP nodes in `{}`...", data_dir.display());

    let mut cluster = LiveLocalCluster::spawn(data_dir, 256 * 1024)
        .expect("failed to boot 5-node P2P cluster");
    let mut rng = ShakeRng::from_os();

    let capsule_path = data_dir.join("operator.vckey");
    let mut continuum = if capsule_path.exists() {
        load_hot_continuum_capsule(&capsule_path).expect("failed to load hot operator.vckey")
    } else {
        let mut c = HashRatchetContinuum::create("Operator", &mut rng);
        let frontier = cluster.fetch_frontier().expect("status over Plane 1");
        let origin = PlanetarySectors::frankfurt(cluster.clock_ns);
        let auth = CausalCell::cold_root_message(&c.continuum_id, 0, &c.active_wots_pk);
        let sig = c.sign_cold_root(&auth, &mut rng);
        let spk = c.sphincs_pk();
        let label = c.label.clone();

        // Shatter cold SPHINCS+ root into 5-Node Dark OTP IT-MPC & WIPE from hot memory/disk!
        let cold_chunks = c.extract_cold_root_chunks_and_wipe().unwrap();
        let mut cold_burned = 0usize;
        for (idx, chunk) in cold_chunks.into_iter().enumerate() {
            let shares = shamir_share(chunk, 5, 2, &mut rng);
            cold_burned += cluster
                .store_mpc_shares_dark(0xC01D_0000 + idx as u64, &shares)
                .unwrap();
        }

        let cell = build_signed_cell_write_ahead(
            &mut c,
            &capsule_path,
            frontier,
            origin,
            CausalPayload::ContinuumGenesis {
                label,
                sphincs_pk: spk,
                sphincs_sig: sig,
            },
            &mut rng,
        )
        .unwrap();
        let fin_nodes = cluster.submit_via_p2p_gossip(&cell).unwrap();
        println!(
            "  Continuum `{}..` submitted to 1 node -> P2P gossip finalized {fin_nodes}/5 QuorumCert (0 OTP).",
            c.continuum_id.short_hex()
        );
        println!(
            "  Cold SPHINCS+ root SHATTERED into 5 Dark OTP IT-MPC nodes ({cold_burned} B) & WIPED!"
        );
        c
    };

    // Track minted local Minicrypt notes `(commitment, value, salt)` + last transfer cell for `[d]` replay test
    let mut my_notes: Vec<(Hash512, u64, [u8; 32])> = Vec::new();
    let mut last_xfer_cell: Option<CausalCell> = None;
    let mut mpc_session_seq: u64 = 1;

    loop {
        let g0 = cluster.nodes[0].state.lock().unwrap();
        let cell_count = g0.lattice.cells.len();
        let live_notes_cnt = g0.lattice.note_commitments.len();
        let null_cnt = g0.lattice.spent_nullifiers.len();
        drop(g0);

        let min_dark_kb = cluster
            .clients
            .iter()
            .map(|c| c.tx_pad.remaining_bytes().min(c.rx_pad.remaining_bytes()) / 1024)
            .min()
            .unwrap_or(0);
        let total_dark_burned: usize = cluster.clients.iter().map(|c| c.total_dark_otp_burned).sum();

        println!("\n--------------------------------------------------------------------------------");
        println!(
            "  Continuum : {}.. | WOTS+ ep={} | Hot cold-root=NONE | Cells={} | Notes={} (spent={})",
            continuum.continuum_id.short_hex(),
            continuum.epoch,
            cell_count,
            live_notes_cnt,
            null_cnt
        );
        println!(
            "  Dark OTP  : min fuel={} KB/link | total burned={} B (0 B used on Plane-1 P2P!)",
            min_dark_kb, total_dark_burned
        );
        println!("--------------------------------------------------------------------------------");
        println!("  [1] Blind Seal file or text (SHA3-512 ONLY -> 1-node P2P gossip, 0 OTP)");
        println!("  [2] Private True-ZK F_p2 STARK Transfer (blinded 128-bit -> P2P gossip, 0 OTP)");
        println!("  [3] Post-Quantum Note Mint / Transfer (SHA3-512 Commitment + Nullifier, 0 OTP)");
        println!("  [4] Dark 5-Node IT-MPC Vault (fixed 256B OTP + Byzantine liar detection)");
        println!("  [5] Inspect Live Lattice, QuorumCerts, Hot Capsule & Dark OTP Fuel");
        println!("  [6] Forge Raw OS-Entropy Directed .vcpad Pair for a friend / remote VPS");
        println!("  [7] Run Quarantined Physics Lab & 12-Attack Red-Team Suite");
        println!("  [0] Quit (state & QuorumCerts persisted on disk)");

        match prompt("\n> ").as_str() {
            "1" => {
                let mode = prompt("  Blind-seal [t]ext or [f]ile path? (t/f): ");
                let (content_hash, context_tag) = if mode.eq_ignore_ascii_case("f") {
                    let p = prompt("  File path (hashed locally, NEVER sent to lattice): ");
                    match fs::read(&p) {
                        Ok(bytes) => (
                            Hash512(sha3_512(&bytes)),
                            Hash256::domain(b"VC-FILE-CTX", &[p.as_bytes()]),
                        ),
                        Err(e) => {
                            println!("  Read error: {e}");
                            continue;
                        }
                    }
                } else {
                    let msg = prompt("  Text (hashed locally via SHA3-512, NEVER sent in plaintext): ");
                    let salt = rng.random_array::<16>();
                    (
                        Hash512(sha3_512(msg.as_bytes())),
                        Hash256::domain(b"VC-TXT-CTX", &[&salt]),
                    )
                };
                let frontier = cluster.fetch_frontier().unwrap();
                let cell = build_signed_cell_write_ahead(
                    &mut continuum,
                    &capsule_path,
                    frontier,
                    PlanetarySectors::frankfurt(cluster.clock_ns),
                    CausalPayload::CausalSeal {
                        content_hash,
                        context_tag,
                    },
                    &mut rng,
                )
                .unwrap();
                match cluster.submit_via_p2p_gossip(&cell) {
                    Ok(fin) => println!(
                        "  BLIND-SEALED via 1-node P2P gossip -> {fin}/5 QuorumCert finalized (0 OTP)! Cell {}..",
                        cell.cell_id.short_hex()
                    ),
                    Err(e) => println!("  REJECTED: {e}"),
                }
            }
            "2" => {
                let s: u64 = prompt("  Private sender balance (e.g. 100000): ")
                    .parse()
                    .unwrap_or(100_000);
                let r: u64 = prompt("  Private receiver balance (e.g. 25000): ")
                    .parse()
                    .unwrap_or(25_000);
                let amt: u64 = prompt("  Private transfer amount (e.g. 12345): ")
                    .parse()
                    .unwrap_or(12_345);
                match ExecutionTrace::build(TransferWitness {
                    init_sender: s,
                    init_receiver: r,
                    amount: amt,
                    init_acc: Fp::random(&mut rng),
                }) {
                    Ok(trace) => {
                        let t0 = Instant::now();
                        let proof = stark_prove(&trace);
                        let p_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        let frontier = cluster.fetch_frontier().unwrap();
                        let cell = build_signed_cell_write_ahead(
                            &mut continuum,
                            &capsule_path,
                            frontier,
                            PlanetarySectors::tokyo(cluster.clock_ns),
                            CausalPayload::StarkPrivateTransition {
                                memo: "v4-gossip-zk-fp2".into(),
                                proof,
                            },
                            &mut rng,
                        )
                        .unwrap();
                        match cluster.submit_via_p2p_gossip(&cell) {
                            Ok(fin) => println!(
                                "  TRUE-ZK F_p2 STARK ({p_ms:.1} ms) -> P2P gossip finalized {fin}/5 QuorumCert (0 OTP)! Cell {}..",
                                cell.cell_id.short_hex()
                            ),
                            Err(e) => println!("  REJECTED: {e}"),
                        }
                    }
                    Err(e) => println!("  Invalid witness: {e}"),
                }
            }
            "3" => {
                println!("  [m] Mint NoteCommitment | [t] Transfer held Note (with Nullifier) | [d] Test Double-Spend");
                match prompt("  Choice (m/t/d): ").as_str() {
                    "m" => {
                        let v: u64 = prompt("  Amount (e.g. 1000): ").parse().unwrap_or(1000);
                        let salt = rng.random_array::<32>();
                        let nc = NoteCommitment::create(&continuum.continuum_id, v, &salt);
                        let frontier = cluster.fetch_frontier().unwrap();
                        let cell = build_signed_cell_write_ahead(
                            &mut continuum,
                            &capsule_path,
                            frontier,
                            PlanetarySectors::reykjavik(cluster.clock_ns),
                            CausalPayload::NoteMint { output: nc },
                            &mut rng,
                        )
                        .unwrap();
                        match cluster.submit_via_p2p_gossip(&cell) {
                            Ok(fin) => {
                                my_notes.push((nc.commitment, v, salt));
                                println!(
                                    "  MINTED Note {}.. (val={v}) -> {fin}/5 QuorumCert finalized (0 OTP)!",
                                    nc.commitment.short_hex()
                                );
                            }
                            Err(e) => println!("  REJECTED: {e}"),
                        }
                    }
                    "t" => {
                        let Some(&(comm, val, salt)) = my_notes.last() else {
                            println!("  No held note yet — mint one first with [m].");
                            continue;
                        };
                        let null = NoteCommitment::derive_nullifier(&continuum.continuum_id, val, &salt);
                        let out_salt = rng.random_array::<32>();
                        let out_nc = NoteCommitment::create(&continuum.continuum_id, val, &out_salt);
                        let frontier = cluster.fetch_frontier().unwrap();
                        let cell = build_signed_cell_write_ahead(
                            &mut continuum,
                            &capsule_path,
                            frontier,
                            PlanetarySectors::frankfurt(cluster.clock_ns),
                            CausalPayload::NoteTransfer {
                                input_commitment: comm,
                                input_value: val,
                                input_salt: salt,
                                nullifier: null,
                                outputs: vec![out_nc],
                            },
                            &mut rng,
                        )
                        .unwrap();
                        match cluster.submit_via_p2p_gossip(&cell) {
                            Ok(fin) => {
                                my_notes.pop();
                                my_notes.push((out_nc.commitment, val, out_salt));
                                last_xfer_cell = Some(cell);
                                println!(
                                    "  TRANSFERRED Note -> Nullifier {}.. burned! {fin}/5 QuorumCert (try [d] to test replay/double-spend!)",
                                    null.short_hex()
                                );
                            }
                            Err(e) => println!("  BLOCKED: {e}"),
                        }
                    }
                    "d" => {
                        let Some(ref old_cell) = last_xfer_cell else {
                            println!("  Run [m] then [t] first to have a spent transfer to attack.");
                            continue;
                        };
                        match cluster.submit_via_p2p_gossip(old_cell) {
                            Ok(_) => println!("  UNEXPECTED: replay accepted!"),
                            Err(e) => println!("  BLOCKED LIVE BY NODE #0 (your live WOTS+ epoch stays intact!): {e}"),
                        }
                    }
                    _ => {}
                }
            }
            "4" => {
                let val: u64 = prompt("  Secret number to vault across 5 Dark OTP nodes (e.g. 987654321): ")
                    .parse()
                    .unwrap_or(987_654_321);
                let sab = prompt("  Inject 1 Byzantine lying node during recovery? (y/N): ");
                let secret = Fp::new(val);
                let shares = shamir_share(secret, 5, 2, &mut rng);
                let sid = mpc_session_seq;
                mpc_session_seq += 1;
                match cluster.store_mpc_shares_dark(sid, &shares) {
                    Ok(burned) => {
                        println!(
                            "  Stored across 5 Dark 256B OTP nodes (session #{sid}, {burned} OTP B; 0 bits on <=2 nodes)."
                        );
                        if sab.eq_ignore_ascii_case("y") {
                            cluster.nodes[2]
                                .state
                                .lock()
                                .unwrap()
                                .my_mpc_shares
                                .get_mut(&sid)
                                .unwrap()
                                .value += Fp::new(1337);
                            println!("  [SABOTAGE] Corrupted Node #2 (party_id=3) with garbage share!");
                        }
                        match cluster.pull_and_verify_mpc_secret(sid) {
                            Ok((rec, liars, pull_b)) => println!(
                                "  VERIFIED RECOVERY ({pull_b} dark OTP B): secret={rec} | detected Byzantine liars={liars:?}"
                            ),
                            Err(e) => println!("  Recovery failed: {e:?}"),
                        }
                    }
                    Err(e) => println!("  Dark OTP error: {e}"),
                }
            }
            "5" => {
                let g = cluster.nodes[0].state.lock().unwrap();
                println!(
                    "\n  [PLANE 1 — FINALIZED CAUSAL LATTICE ({} cells, NoteRoot={}..)]",
                    g.lattice.cells.len(),
                    g.lattice.note_state_root().short_hex()
                );
                for (i, id) in g.lattice.cell_order.iter().enumerate() {
                    let c = &g.lattice.cells[id];
                    let q_sigs = g
                        .lattice
                        .quorum_certs
                        .get(id)
                        .map(|q| q.attestations.len())
                        .unwrap_or(0);
                    println!(
                        "    #{i} {}.. | ep={} | QuorumCert={q_sigs}/5 | spam_nonce={} | {}",
                        id.short_hex(),
                        c.epoch,
                        c.spam_nonce,
                        c.payload.kind_name()
                    );
                }
                drop(g);
                println!("\n  [HOT CAPSULE] has_hot_cold_root={} (strictly false — zero static root on hot disk)", continuum.has_hot_cold_root());
                println!("  [PLANE 2 — DARK 256B OTP FUEL (raw OS entropy, MAC-before-burn)]");
                for (i, c) in cluster.clients.iter().enumerate() {
                    println!(
                        "    Sector #{} ({:<9}) pub={} dark={} | TX rem={} KB (used={} B) | RX rem={} KB (used={} B)",
                        i,
                        cluster.nodes[i].sector_name,
                        c.public_addr.port(),
                        c.dark_addr.port(),
                        c.tx_pad.remaining_bytes() / 1024,
                        c.tx_pad.burned_bytes(),
                        c.rx_pad.remaining_bytes() / 1024,
                        c.rx_pad.burned_bytes()
                    );
                }
            }
            "6" => {
                let name = prompt("  Peer name (e.g. vps-frankfurt): ");
                let kb: usize = prompt("  Raw OS-entropy pad size in KB (e.g. 256): ")
                    .parse()
                    .unwrap_or(256);
                let out_dir = data_dir.join("forged-pads");
                let tx = out_dir.join(format!("{name}_tx.vcpad"));
                let rx = out_dir.join(format!("{name}_rx.vcpad"));
                match DiskOtpPad::forge_directed_pair(&tx, &rx, kb * 1024) {
                    Ok(()) => {
                        println!("  Forged {kb} KB RAW OS-entropy directed OTP pair (0o600):");
                        println!("    TX (keep locally) : {}", tx.display());
                        println!("    RX (give offline) : {}", rx.display());
                    }
                    Err(e) => println!("  Forge failed: {e}"),
                }
            }
            "7" => {
                run_physics_lab();
                run_redteam();
            }
            "0" | "q" | "quit" | "exit" => {
                println!("  Shutting down 5 autonomous P2P nodes. State & QuorumCerts persisted in `{}`.", data_dir.display());
                break;
            }
            _ => println!("  Choose 0..7."),
        }
    }
}

fn run_physics_lab() {
    println!("\n================================================================================");
    println!("  VIBECODED CHAIN — QUARANTINED QUANTUM & RELATIVISTIC PHYSICS LAB");
    println!("  [SIMULATOR / HARDWARE INTERFACE — NOT claimed as classical-RAM quantum hardware]");
    println!("================================================================================");
    let mut rng = ShakeRng::from_seed(b"vibecoded-physics-lab-v4");
    let mut net = PlanetaryConstellation::bootstrap(&mut rng);
    for (i, sec) in net.sectors.iter().enumerate() {
        let rep = &net.diqkd_reports[i];
        println!(
            "  [DI-QKD Sim] Sector #{}: {:<9} | CHSH S={:.3} (cert={:.3} > 2.0) | QBER={:.2}% | Holevo={:.3}",
            sec.sector_id,
            sec.name,
            rep.chsh_observed,
            rep.chsh_certified_lower,
            rep.qber_observed * 100.0,
            rep.eve_holevo_bound
        );
    }
    let note = net.quantum_vault.mint_decentralized(50_000, &mut rng);
    let (fresh, receipt) = net
        .quantum_vault
        .verify_and_remint(note, &mut net.otp_mesh, &mut rng)
        .unwrap();
    println!(
        "  [Quantum Money Sim] Blind BGW IT-MPC redemption PASSED -> fresh serial {}.. ({} OTP B)",
        fresh.serial.short_hex(),
        receipt.otp_bytes_burned
    );
    let fr = PlanetarySectors::frankfurt(1_000_000_000.0);
    let tk = PlanetarySectors::tokyo(0.0);
    let rel = RelativisticCommitTranscript::run_honest(fr, tk, 4_500_000.0, Fp::new(42), &mut rng);
    assert!(rel.verify().is_ok());
    println!(
        "  [Relativistic Sim] Frankfurt <-> Tokyo ({:.1} km) | light barrier={:.2} ms | reveal=4.50 ms -> VALID",
        fr.spatial_distance_m(&tk) / 1000.0,
        fr.light_travel_time_ns(&tk) / 1_000_000.0
    );
}

/// 12-Attack Red-Team Regression Suite (covers ALL v0.1..v0.4 security guarantees!).
fn run_redteam() {
    println!("\n================================================================================");
    println!("  RED-TEAM ADVERSARIAL SUITE v0.4 — 12 LIVE ATTACKS");
    println!("================================================================================");
    let mut rng = ShakeRng::from_seed(b"vibecoded-redteam-v4");
    let mut passed = 0usize;

    // 1. SPHINCS+ bit-flip & WOTS+ replay
    print!("  [ 1/12] Minicrypt SPHINCS+ forgery & WOTS+ replay.................. ");
    {
        let mut net = PlanetaryConstellation::bootstrap(&mut rng);
        let mut alice = HashRatchetContinuum::create("Alice", &mut rng);
        let auth = CausalCell::cold_root_message(&alice.continuum_id, 0, &alice.active_wots_pk);
        let mut bad_sig = alice.sign_cold_root(&auth, &mut rng);
        bad_sig.fors_sigs[0].secret_leaf[0] ^= 0x01;
        assert!(!sphincs_verify(&alice.sphincs_pk(), &auth, &bad_sig));
        let good_sig = alice.sign_cold_root(&auth, &mut rng);
        let spk = alice.sphincs_pk();
        let gen_cell = net.build_cell(
            &mut alice,
            0,
            CausalPayload::ContinuumGenesis {
                label: "Alice".into(),
                sphincs_pk: spk,
                sphincs_sig: good_sig,
            },
            &mut rng,
        );
        let replay = gen_cell.clone();
        net.submit_and_finalize(gen_cell, &mut rng).unwrap();
        assert_eq!(net.lattice.stage_cell(replay), Err(LatticeError::DuplicateCell));
    }
    println!("BLOCKED");
    passed += 1;

    // 2. STARK inflation & modular wrap-around
    print!("  [ 2/12] STARK coin inflation & F_p wrap-around forgery............. ");
    {
        let mut bad = ExecutionTrace::build(TransferWitness {
            init_sender: 500,
            init_receiver: 100,
            amount: 200,
            init_acc: Fp::new(77),
        })
        .unwrap();
        bad.cols[1][TRACE_LEN - 1] += Fp::new(1_000_000);
        assert!(!stark_verify(&stark_prove(&bad)));
    }
    println!("BLOCKED");
    passed += 1;

    // 3. STARK Lagrange interpolation witness extraction
    print!("  [ 3/12] STARK Lagrange witness extraction on 32 FRI queries........ ");
    {
        let trace = ExecutionTrace::build(TransferWitness {
            init_sender: 777_777,
            init_receiver: 111_111,
            amount: 55_555,
            init_acc: Fp::new(1234),
        })
        .unwrap();
        let proof = stark_prove(&trace);
        assert!(stark_verify(&proof));
        let omega_d = Fp::two_adic_root(LOG_LDE_LEN);
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for q in &proof.queries {
            let x = Fp::GENERATOR * omega_d.pow(q.index as u64);
            if !xs.contains(&x) {
                xs.push(x);
                ys.push(q.trace_row[0]);
            }
        }
        assert_ne!(lagrange_eval(&xs, &ys, Fp::ONE), Fp::new(777_777));
    }
    println!("BLOCKED (36-coeff ZK blinding)");
    passed += 1;

    // 4. Eve intercept-resend & Trojan classical QKD box
    print!("  [ 4/12] DI-QKD Eve eavesdropping & Trojan classical QKD box........ ");
    {
        let cfg = DiQkdConfig {
            total_rounds: 16_000,
            ..Default::default()
        };
        let mut eve = EprPhysicsChannel::eve_intercept_resend(0.0, ShakeRng::from_seed(b"eve-rt"));
        assert!(matches!(
            run_diqkd_session(&mut eve, &cfg, &mut rng),
            Err(DiQkdAbort::BellInequalityNotViolated { .. })
        ));
        let mut trojan = TrojanClassicalBox::new(ShakeRng::from_seed(b"trojan-rt"));
        assert!(matches!(
            run_diqkd_session(&mut trojan, &cfg, &mut rng),
            Err(DiQkdAbort::BellInequalityNotViolated { .. })
        ));
    }
    println!("BLOCKED (CHSH <= 2.0)");
    passed += 1;

    // 5. 1-Packet unauthenticated OTP-burn DoS
    print!("  [ 5/12] 1-packet unauthenticated OTP-burn DoS on Carter-Wegman...... ");
    {
        let mut pad = vec![0u8; 256];
        rng.fill_bytes(&mut pad);
        let mut tx = OtpTape::new(pad.clone());
        let mut rx = OtpTape::new(pad);
        let real_frame = tx.encrypt_and_auth(b"secret share").unwrap();
        let mut forged = real_frame.clone();
        forged.ciphertext[0] ^= 0x01;
        assert_eq!(rx.decrypt_and_verify(&forged), Err(OtpError::MacForgeryDetected));
        assert_eq!(rx.burned_bytes(), 0);
        assert_eq!(rx.decrypt_and_verify(&real_frame).unwrap(), b"secret share");
    }
    println!("BLOCKED (0 B burned)");
    passed += 1;

    // 6. Quantum Money cloning
    print!("  [ 6/12] Quantum Money Intercept-Resend & Bužek-Hillery 1->2 clone... ");
    {
        let mut mesh = OtpMesh::from_tape_factory(5, |_, _| {
            let mut k = vec![0u8; 4096];
            rng.fill_bytes(&mut k);
            (OtpTape::new(k.clone()), OtpTape::new(k))
        });
        let mut vault = DecentralizedQuantumVault::new(5, 2);
        let n1 = vault.mint_decentralized(10_000, &mut rng);
        let (ir1, _) = attack_intercept_resend_clone(n1, &mut rng);
        assert_eq!(
            vault.verify_and_remint(ir1, &mut mesh, &mut rng).unwrap_err(),
            VaultError::CounterfeitOrClonedNote
        );
        let n2 = vault.mint_decentralized(10_000, &mut rng);
        let (bh1, _) = attack_buzek_hillery_optimal_clone(n2, &mut rng);
        assert_eq!(
            vault.verify_and_remint(bh1, &mut mesh, &mut rng).unwrap_err(),
            VaultError::CounterfeitOrClonedNote
        );
    }
    println!("BLOCKED");
    passed += 1;

    // 7. Sub-quorum 2/5 IT-MPC compromise & Proactive Refresh
    print!("  [ 7/12] IT-MPC 2/5 compromise (0 bits) & mobile-adversary refresh... ");
    {
        let secret = Fp::new(0x0000_CAFE_BABE_1337);
        let shares = shamir_share(secret, 5, 2, &mut rng);
        let stolen = &shares[..2];
        let alt = construct_consistent_world_for_any_secret(stolen, 5, 2, Fp::new(42));
        assert_eq!(alt[0], stolen[0]);
        assert_eq!(alt[1], stolen[1]);
        assert_eq!(shamir_reconstruct(&alt[..3]), Fp::new(42));
        let refreshed = proactive_refresh_shares(&shares, 2, &mut rng);
        assert_eq!(shamir_reconstruct(&refreshed[..3]), secret);
    }
    println!("NULLIFIED (0.0 bits)");
    passed += 1;

    // 8. Byzantine malicious MPC node
    print!("  [ 8/12] Byzantine MPC node injecting garbage share................. ");
    {
        let secret = Fp::new(314159265);
        let mut shares = shamir_share(secret, 5, 2, &mut rng);
        shares[3].value += Fp::new(888_888);
        let (rec, liars) = reconstruct_verified_byzantine(&shares, 2).unwrap();
        assert_eq!(rec, secret);
        assert_eq!(liars, vec![4]);
    }
    println!("CAUGHT (party #4 exposed)");
    passed += 1;

    // 9. Remote malformed SphincsParams wire panic DoS
    print!("  [ 9/12] Remote malformed SphincsParams (d=0, fors_a=64) panic DoS.. ");
    {
        let mut w = BinWriter::new();
        w.write_u32(0);
        w.write_u32(32);
        w.write_u32(999);
        w.write_u32(64);
        w.write_fixed(&[0u8; 32]);
        w.write_fixed(&[0u8; 32]);
        let bytes = w.into_bytes();
        let mut r = BinReader::new(&bytes);
        assert_eq!(decode_sphincs_pk(&mut r), Err(CodecError::DisallowedSphincsParams));
    }
    println!("BLOCKED");
    passed += 1;

    // 10. Relativistic 1.0c superluminal collusion
    print!("  [10/12] Relativistic 1.0c laser collusion & blind guess............ ");
    {
        let fr = PlanetarySectors::frankfurt(1_000_000_000.0);
        let tk = PlanetarySectors::tokyo(0.0);
        let relay = RelativisticCommitTranscript::attempt_collusion_relay(
            fr,
            tk,
            Fp::new(100),
            Fp::new(999_999),
            1.0,
            &mut rng,
        );
        assert!(matches!(
            relay.verify(),
            Err(RelativisticError::CausalWindowViolated { .. })
        ));
    }
    println!("BLOCKED");
    passed += 1;

    // 11. NEW v0.4: Gasless Spam Flood + Post-Quantum Note Double-Spend!
    print!("  [11/12] Gasless spam cell & Minicrypt Note double-spend attack..... ");
    {
        let mut net = PlanetaryConstellation::bootstrap(&mut rng);
        let mut alice = HashRatchetContinuum::create("Alice", &mut rng);
        let auth = CausalCell::cold_root_message(&alice.continuum_id, 0, &alice.active_wots_pk);
        let sig = alice.sign_cold_root(&auth, &mut rng);
        let spk = alice.sphincs_pk();
        let mut g = net.build_cell(
            &mut alice,
            0,
            CausalPayload::ContinuumGenesis {
                label: "Alice".into(),
                sphincs_pk: spk,
                sphincs_sig: sig,
            },
            &mut rng,
        );
        // Spam cell without SHAKE256 anti-spam work -> rejected!
        let valid_nonce = g.spam_nonce;
        g.spam_nonce = valid_nonce.wrapping_add(1);
        while verify_antispam(&g.cell_id, g.spam_nonce, DEFAULT_ANTISPAM_BITS) {
            g.spam_nonce = g.spam_nonce.wrapping_add(1);
        }
        assert!(matches!(
            net.lattice.stage_cell(g.clone()),
            Err(LatticeError::InsufficientAntiSpamWork { .. })
        ));
        g.spam_nonce = valid_nonce;
        net.submit_and_finalize(g, &mut rng).unwrap();

        let salt = rng.random_array::<32>();
        let nc = NoteCommitment::create(&alice.continuum_id, 1000, &salt);
        let mint = net.build_cell(&mut alice, 0, CausalPayload::NoteMint { output: nc }, &mut rng);
        net.submit_and_finalize(mint, &mut rng).unwrap();

        let null = NoteCommitment::derive_nullifier(&alice.continuum_id, 1000, &salt);
        let out1 = NoteCommitment::create(&alice.continuum_id, 1000, &[1u8; 32]);
        let spend1 = net.build_cell(
            &mut alice,
            1,
            CausalPayload::NoteTransfer {
                input_commitment: nc.commitment,
                input_value: 1000,
                input_salt: salt,
                nullifier: null,
                outputs: vec![out1],
            },
            &mut rng,
        );
        net.submit_and_finalize(spend1, &mut rng).unwrap();

        let out2 = NoteCommitment::create(&alice.continuum_id, 1000, &[2u8; 32]);
        let spend2 = net.build_cell(
            &mut alice,
            2,
            CausalPayload::NoteTransfer {
                input_commitment: nc.commitment,
                input_value: 1000,
                input_salt: salt,
                nullifier: null,
                outputs: vec![out2],
            },
            &mut rng,
        );
        assert_eq!(net.lattice.stage_cell(spend2), Err(LatticeError::NullifierAlreadySpent));
    }
    println!("BLOCKED");
    passed += 1;

    // 12. NEW v0.4: Split-Brain / Equivocation Race at identical `(continuum_id, epoch)`!
    print!("  [12/12] Split-brain equivocation fork at identical epoch........... ");
    {
        let mut net = PlanetaryConstellation::bootstrap(&mut rng);
        let mut bob = HashRatchetContinuum::create("Bob", &mut rng);
        let auth = CausalCell::cold_root_message(&bob.continuum_id, 0, &bob.active_wots_pk);
        let sig = bob.sign_cold_root(&auth, &mut rng);
        let spk = bob.sphincs_pk();
        let g = net.build_cell(
            &mut bob,
            0,
            CausalPayload::ContinuumGenesis {
                label: "Bob".into(),
                sphincs_pk: spk,
                sphincs_sig: sig,
            },
            &mut rng,
        );
        net.submit_and_finalize(g, &mut rng).unwrap();

        let past = net.lattice.current_frontier();
        let origin = PlanetarySectors::frankfurt(net.clock_ns);
        let (_, _, ep, w_sk, w_pk, w_addr) = bob.export_hot_persisted();
        let k1 = WotsOneTimeKey::from_seeds(w_sk, w_pk, w_addr);
        let k2 = WotsOneTimeKey::from_seeds(w_sk, w_pk, w_addr);
        let nxt = WotsOneTimeKey::generate(&mut rng, w_addr).public_key();
        let p1 = CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"fork-1")),
            context_tag: Hash256::ZERO,
        };
        let p2 = CausalPayload::CausalSeal {
            content_hash: Hash512(sha3_512(b"fork-2")),
            context_tag: Hash256::ZERO,
        };
        let d1 = CausalCell::compute_signing_digest(&past, &origin, &bob.continuum_id, ep, &bob.active_wots_pk, &nxt, &p1.digest());
        let s1 = k1.sign_once(&d1.0);
        let mut c1 = CausalCell {
            cell_id: CausalCell::compute_cell_id(&d1, &s1),
            past_cone: past.clone(),
            origin,
            continuum_id: bob.continuum_id,
            epoch: ep,
            wots_pk: bob.active_wots_pk,
            next_wots_pk: nxt,
            payload: p1,
            ratchet_sig: s1,
            spam_nonce: 0,
        };
        c1.stamp_antispam(DEFAULT_ANTISPAM_BITS);

        let d2 = CausalCell::compute_signing_digest(&past, &origin, &bob.continuum_id, ep, &bob.active_wots_pk, &nxt, &p2.digest());
        let s2 = k2.sign_once(&d2.0);
        let mut c2 = CausalCell {
            cell_id: CausalCell::compute_cell_id(&d2, &s2),
            past_cone: past,
            origin,
            continuum_id: bob.continuum_id,
            epoch: ep,
            wots_pk: bob.active_wots_pk,
            next_wots_pk: nxt,
            payload: p2,
            ratchet_sig: s2,
            spam_nonce: 0,
        };
        c2.stamp_antispam(DEFAULT_ANTISPAM_BITS);

        let id1 = net.lattice.stage_cell(c1).unwrap();
        assert_eq!(
            net.lattice.stage_cell(c2),
            Err(LatticeError::EquivocationConflict { existing_cell: id1 })
        );
    }
    println!("BLOCKED (Equivocation Lock)");
    passed += 1;

    println!("  RED-TEAM SCORE: {passed}/12 ATTACKS MATHEMATICALLY & PHYSICALLY DEFEATED!");
}

fn run_benchmarks() {
    println!("\n================================================================================");
    println!("  VIBECODED CHAIN v0.4 — FROM-SCRATCH BENCHMARKS (ZERO EXTERNAL CRATES)");
    println!("================================================================================");
    let mut rng = ShakeRng::from_seed(b"vibecoded-bench-v4");

    let data = vec![0xABu8; 64 * 1024];
    let mut out = [0u8; 64];
    let t = Instant::now();
    for _ in 0..200 {
        shake256(&data, &mut out);
    }
    println!(
        "  SHAKE256 (Keccak-f[1600]):               {:>8.1} MB/s",
        (200.0 * 64.0 / 1024.0) / t.elapsed().as_secs_f64()
    );

    let dummy_id = Hash512(sha3_512(b"antispam-bench"));
    let t = Instant::now();
    for _ in 0..20 {
        let _ = lc_lattice::cell::solve_antispam(&dummy_id, DEFAULT_ANTISPAM_BITS);
    }
    println!(
        "  Anti-Spam SHAKE256 Stamp (12 bits):      {:>8.2} ms (invisible to humans, stops spam)",
        t.elapsed().as_secs_f64() * 1000.0 / 20.0
    );

    let msg = [0x42u8; 32];
    let t = Instant::now();
    let mut pk_last = None;
    let mut sig_last = None;
    for i in 0..50u64 {
        let sk = WotsOneTimeKey::generate(
            &mut rng,
            WotsAddress {
                layer: 0,
                tree: i,
                keypair: 0,
            },
        );
        pk_last = Some(sk.public_key());
        sig_last = Some(sk.sign_once(&msg));
    }
    let wots_ms = t.elapsed().as_secs_f64() * 1000.0 / 50.0;
    let (pk, sig) = (pk_last.unwrap(), sig_last.unwrap());
    let t = Instant::now();
    for _ in 0..200 {
        assert!(wots_verify(&pk, &msg, &sig));
    }
    println!(
        "  WOTS+ Ratchet (gen+sign / verify):       {:>8.2} ms / {:>6.3} ms",
        wots_ms,
        t.elapsed().as_secs_f64() * 1000.0 / 200.0
    );

    let t = Instant::now();
    let sk = SphincsSecretKey::generate(&mut rng, SphincsParams::LIGHTCONE_STANDARD);
    let spx_kg = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let spx_sig = sk.sign(b"bench", &mut rng);
    let spx_s = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    for _ in 0..20 {
        assert!(sphincs_verify(&sk.public_key(), b"bench", &spx_sig));
    }
    println!(
        "  SPHINCS+ STANDARD 2^16 (kg / s / ver):   {:>8.2} ms / {:>6.2} ms / {:>6.3} ms",
        spx_kg,
        spx_s,
        t.elapsed().as_secs_f64() * 1000.0 / 20.0
    );

    let trace = ExecutionTrace::build(TransferWitness {
        init_sender: 9_000_000,
        init_receiver: 1_000_000,
        amount: 777_777,
        init_acc: Fp::new(12345),
    })
    .unwrap();
    let t = Instant::now();
    let proof = stark_prove(&trace);
    let sp = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    for _ in 0..10 {
        assert!(stark_verify(&proof));
    }
    println!(
        "  True-ZK F_p2 DEEP-FRI STARK (p / v):     {:>8.2} ms / {:>6.3} ms (128-bit ext + blinding)",
        sp,
        t.elapsed().as_secs_f64() * 1000.0 / 10.0
    );

    let mut mesh = OtpMesh::from_tape_factory(5, |_, _| {
        let mut k = vec![0u8; 65536];
        rng.fill_bytes(&mut k);
        (OtpTape::new(k.clone()), OtpTape::new(k))
    });
    let sa = shamir_share(Fp::new(42), 5, 2, &mut rng);
    let sb = shamir_share(Fp::new(99), 5, 2, &mut rng);
    let t = Instant::now();
    for _ in 0..100 {
        let _ = bgw_multiply(&mut mesh, &sa, &sb, 2, &mut rng).unwrap();
    }
    println!(
        "  BGW IT-MPC Multiply (5-node MAC-first):  {:>8.3} ms",
        t.elapsed().as_secs_f64() * 1000.0 / 100.0
    );
}

fn run_standalone_node(args: &[String]) {
    if args.len() < 5 {
        eprintln!("Usage: vibecoded-chain node <pub_ip:p> <dark_ip:p> <dir> <tx.vcpad> <rx.vcpad> [sector_id] [peer_pub_ip:p ...]");
        std::process::exit(1);
    }
    let pub_bind = &args[0];
    let dark_bind = &args[1];
    let dir = PathBuf::from(&args[2]);
    let tx_path = PathBuf::from(&args[3]);
    let rx_path = PathBuf::from(&args[4]);
    let sector_id: u16 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(0);
    let peers: Vec<SocketAddr> = args
        .iter()
        .skip(6)
        .filter_map(|s| s.parse().ok())
        .collect();

    let mut rng = ShakeRng::from_os();
    let sk = SphincsSecretKey::generate(&mut rng, SphincsParams::LIGHTCONE_STANDARD);
    let mut keys = HashMap::new();
    keys.insert(sector_id, sk.public_key());

    let dark_pads = DarkLinkPads {
        tx_pad: DiskOtpPad::open(&tx_path).expect("open tx.vcpad"),
        rx_pad: DiskOtpPad::open(&rx_path).expect("open rx.vcpad"),
    };

    let coord = match sector_id {
        0 => PlanetarySectors::tokyo(0.0),
        1 => PlanetarySectors::frankfurt(0.0),
        2 => PlanetarySectors::sao_paulo(0.0),
        3 => PlanetarySectors::reykjavik(0.0),
        _ => PlanetarySectors::singapore(0.0),
    };

    let node = RunningNode::start(
        pub_bind,
        dark_bind,
        dir.clone(),
        sector_id,
        format!("Sector-{sector_id}"),
        coord,
        sk,
        keys,
        1,
        dark_pads,
    )
    .expect("start two-plane standalone node");
    node.set_peers(peers.clone());

    println!(
        "Vibecoded Chain v0.4 node online | Plane 1 (Public P2P): {} | Plane 2 (Dark 256B OTP): {} | peers={}",
        node.public_addr,
        node.dark_addr,
        peers.len()
    );
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn run_public_ping(args: &[String]) {
    if args.is_empty() {
        eprintln!("Usage: vibecoded-chain ping <public_ip:port>");
        std::process::exit(1);
    }
    let addr: SocketAddr = args[0].parse().expect("valid ip:port");
    let t0 = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    let body = encode_public_msg(&PublicWireMessage::StatusReq);
    stream.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    let mut lb = [0u8; 4];
    stream.read_exact(&mut lb).unwrap();
    let len = u32::from_le_bytes(lb) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).unwrap();
    println!(
        "Plane-1 PONG from {addr} in {:.2} ms (0 OTP bytes consumed!)",
        t0.elapsed().as_secs_f64() * 1000.0
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("shell");
    match cmd {
        "shell" => {
            let dir = if args.get(1).map(|s| s.as_str()) == Some("--dir") {
                PathBuf::from(args.get(2).expect("missing path after --dir"))
            } else {
                PathBuf::from(".vibecoded-data")
            };
            run_sovereign_console(&dir);
        }
        "pad" if args.get(1).map(|s| s.as_str()) == Some("forge") => {
            if args.len() < 4 {
                eprintln!("Usage: vibecoded-chain pad forge <tx.vcpad> <rx.vcpad> [kb]");
                std::process::exit(1);
            }
            let kb: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(256);
            DiskOtpPad::forge_directed_pair(&args[2], &args[3], kb * 1024)
                .expect("forge raw OS-entropy OTP pair");
            println!("Forged {kb} KB RAW OS-entropy directed OTP pair: TX={} | RX={}", args[2], args[3]);
        }
        "node" => run_standalone_node(&args[1..]),
        "ping" => run_public_ping(&args[1..]),
        "lab" => run_physics_lab(),
        "redteam" => run_redteam(),
        "bench" => run_benchmarks(),
        "all" => {
            run_physics_lab();
            run_redteam();
            run_benchmarks();
        }
        _ => {
            println!("Vibecoded Chain v0.4 — P2P Minicrypt Mesh + Sovereign Dark IT-MPC Vault:");
            println!("  vibecoded-chain                                       (Interactive 5-node P2P console)");
            println!("  vibecoded-chain pad forge <tx.vcpad> <rx.vcpad> [kb]  (Raw OS-entropy OTP pair)");
            println!("  vibecoded-chain node <pub> <dark> <dir> <tx> <rx> [id] [peers...]");
            println!("  vibecoded-chain ping <pub_ip:port>                    (Ping Plane 1, 0 OTP burned)");
            println!("  vibecoded-chain lab | redteam | bench | all");
        }
    }
}
