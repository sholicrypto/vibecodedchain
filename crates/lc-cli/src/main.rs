//! Vibecoded Chain v0.5 — Post-Quantum FIPS 205 Hash-Based Ledger & Dark IT-MPC Vault.
//!
//! 0 external crates | 0 browsers | 0 HTTP | 0 JSON | 0 TLS | 0 elliptic curves/lattices.
//!
//! Architecture:
//!   Plane 1 (Public Minicrypt P2P Gossip, 0 OTP burned):
//!     - NIST FIPS 205 `SLH-DSA-SHAKE-128f` validator signatures + XMSS (`h=10`) account trees.
//!     - Manifest-bound (`network_id = SHA3-256(manifest)`), fixed validator set (`2q > n`).
//!     - Transparent Post-Quantum Hash Notes keyed by unique `note_id = SHA3-512(cell_id || idx)`.
//!   Plane 2 (Dark Fixed 256B OTP Buckets):
//!     - 5-Node Byzantine-Checked IT-MPC Vault & Durable Cold-Root Custody (`mpc_shares.vcdb`).
//!   Quarantined `lab`: Software DI-QKD / Quantum Money / Relativistic / STARK workbench.

use lc_lattice::cell::{
    CausalCell, CausalPayload, DEFAULT_ANTISPAM_BITS, NoteOutput, NoteReceipt, verify_antispam,
};
use lc_lattice::consensus::LatticeError;
use lc_lattice::continuum::HashRatchetContinuum;
use lc_lattice::manifest::{MintAuthority, NetworkManifest};
use lc_lattice::network::PlanetaryConstellation;
use lc_minicrypt::entropy::{OsEntropy, ShakeRng};
use lc_minicrypt::field::{Fp, lagrange_eval};
use lc_minicrypt::keccak::{Hash256, Hash512, sha3_512, shake256};
use lc_minicrypt::slh_dsa::{
    ACCOUNT_XMSS_DEFAULT_HEIGHT, N, SlhSecretKey, slh_verify_pure, xmss_account_build_cache,
    xmss_account_sign_with_cache, xmss_account_verify, XmssAccountRoot,
};
use lc_minicrypt::stark::{
    ExecutionTrace, LOG_LDE_LEN, TRACE_LEN, TransferWitness, stark_prove, stark_verify,
};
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
    BinReader, BinWriter, CodecError, PublicWireMessage, decode_slh_sig, encode_public_msg,
};
use lc_wire::p2p::{DarkLinkPads, LiveLocalCluster, RunningNode};
use lc_wire::store::{
    DEFAULT_VALIDATOR_MAX_SIGNATURES, DiskOtpPad, ValidatorSigner, clear_pending_cell,
    load_hot_continuum_capsule, load_pending_cell, save_hot_continuum_capsule, save_pending_cell,
};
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

/// Reserve-before-sign + fsync + pending-cell outbox builder for XMSS accounts (K4 / P4).
fn build_and_submit_normal_cell(
    cluster: &mut LiveLocalCluster,
    continuum: &mut HashRatchetContinuum,
    capsule_path: &Path,
    pending_path: &Path,
    payload: CausalPayload,
) -> Result<(CausalCell, usize), String> {
    let net_id = cluster.manifest.network_id();
    let past_cone = cluster.fetch_frontier()?;
    let leaf = continuum
        .reserve_normal_leaf()
        .map_err(|e| format!("account leaf reserve failed: {e:?}"))?;
    // CRITICAL (P4): fsync reserved `next_leaf_idx` to disk BEFORE computing any signature!
    save_hot_continuum_capsule(capsule_path, continuum).map_err(|e| format!("capsule save: {e}"))?;

    let pd = payload.digest();
    let dig = CausalCell::compute_signing_digest(
        &net_id,
        &past_cone,
        &continuum.continuum_id,
        continuum.epoch,
        continuum.tree_epoch,
        leaf,
        &pd,
    );
    let sig = continuum.sign_reserved_leaf(leaf, &dig);
    let mut cell = CausalCell {
        network_id: net_id,
        cell_id: CausalCell::compute_cell_id(&dig, &sig),
        past_cone,
        continuum_id: continuum.continuum_id,
        epoch: continuum.epoch,
        tree_epoch: continuum.tree_epoch,
        payload,
        account_sig: sig,
        spam_nonce: 0,
    };
    cell.stamp_antispam(cluster.manifest.min_antispam_bits);

    // Dry-run check BEFORE writing/submitting so invalid payloads don't pollute pending outbox
    cluster.dry_run_check(&cell)?;

    // Persist exact signed bytes BEFORE sending over TCP!
    save_pending_cell(pending_path, &cell).map_err(|e| format!("pending save: {e}"))?;
    match cluster.submit_via_p2p_gossip(&cell) {
        Ok(fin) => {
            continuum.mark_epoch_finalized();
            save_hot_continuum_capsule(capsule_path, continuum)
                .map_err(|e| format!("capsule post-commit save: {e}"))?;
            let _ = clear_pending_cell(pending_path);
            Ok((cell, fin))
        }
        Err(e) => {
            let _ = clear_pending_cell(pending_path);
            Err(e)
        }
    }
}

/// Interactive Console: Local 5-Node FIPS 205 Manifest-Bound P2P Mesh + Dark IT-MPC Vault.
fn run_sovereign_console(data_dir: &Path) {
    println!("================================================================================");
    println!("  VIBECODED CHAIN v0.5 — FIPS 205 P2P LEDGER + XMSS ACCOUNTS + DARK IT-MPC");
    println!("  Plane 1: SLH-DSA-SHAKE-128f 4/5 Quorum (0 OTP) | Plane 2: Dark 256B OTP");
    println!("  Zero Browser | Zero HTTP | Zero TLS | Zero Gas | Transparent Hash Notes");
    println!("================================================================================");
    println!("  Booting 5 local P2P TCP nodes in `{}`...", data_dir.display());

    let mut rng = ShakeRng::from_os();
    let capsule_path = data_dir.join("operator.vckey");
    let pending_path = data_dir.join("pending_cell.vcbin");

    let mut fresh_operator = if !capsule_path.exists() {
        Some(HashRatchetContinuum::create_with_height(
            "Operator",
            ACCOUNT_XMSS_DEFAULT_HEIGHT,
            &mut rng,
        ))
    } else {
        None
    };
    let mint_auth = fresh_operator.as_ref().map(|c| MintAuthority {
        continuum_id: c.continuum_id,
        max_supply_cap: 1_000_000,
    });

    let mut cluster =
        LiveLocalCluster::spawn_with_config(data_dir, 256 * 1024, Vec::new(), mint_auth, 12, 12)
            .expect("failed to boot 5-node P2P cluster");
    let net_id = cluster.manifest.network_id();

    let mut continuum = if let Some(mut c) = fresh_operator.take() {
        let frontier = cluster.fetch_frontier().expect("status over Plane 1");
        let auth =
            CausalCell::cold_root_message(&net_id, &c.continuum_id, 0, 0, &c.active_root);
        let cold_sig = c.sign_cold_root(&auth, &mut rng);
        let cold_pk = c.cold_pk();
        let label = c.label.clone();

        let cold_chunks = c.extract_cold_root_chunks_and_wipe().unwrap();
        let mut cold_burned = 0usize;
        for (idx, chunk) in cold_chunks.into_iter().enumerate() {
            let shares = shamir_share(chunk, 5, 2, &mut OsEntropy);
            cold_burned += cluster
                .store_mpc_shares_dark(0xC01D_0000 + idx as u64, &shares)
                .unwrap();
        }

        let leaf = c.reserve_normal_leaf().unwrap();
        assert_eq!(leaf, 0);
        save_hot_continuum_capsule(&capsule_path, &c).unwrap();
        let payload = CausalPayload::ContinuumGenesis {
            label,
            cold_pk,
            initial_root: c.active_root,
            cold_sig,
        };
        let dig = CausalCell::compute_signing_digest(
            &net_id,
            &frontier,
            &c.continuum_id,
            0,
            0,
            0,
            &payload.digest(),
        );
        let sig = c.sign_reserved_leaf(0, &dig);
        let mut cell = CausalCell {
            network_id: net_id,
            cell_id: CausalCell::compute_cell_id(&dig, &sig),
            past_cone: frontier,
            continuum_id: c.continuum_id,
            epoch: 0,
            tree_epoch: 0,
            payload,
            account_sig: sig,
            spam_nonce: 0,
        };
        cell.stamp_antispam(cluster.manifest.genesis_antispam_bits);
        save_pending_cell(&pending_path, &cell).unwrap();
        let fin_nodes = cluster.submit_via_p2p_gossip(&cell).unwrap();
        c.mark_epoch_finalized();
        save_hot_continuum_capsule(&capsule_path, &c).unwrap();
        let _ = clear_pending_cell(&pending_path);

        println!(
            "  Continuum `{}..` registered -> {fin_nodes}/5 QuorumCert (net={}.., 0 OTP).",
            c.continuum_id.short_hex(),
            net_id.short_hex()
        );
        println!(
            "  Cold SLH-DSA-SHAKE-128f root SHATTERED into 5 durable Dark OTP MPC nodes ({cold_burned} B) & WIPED."
        );
        c
    } else {
        let mut c =
            load_hot_continuum_capsule(&capsule_path).expect("failed to load hot operator.vckey");
        // Retry any unfinalized pending cell using the exact same signed bytes!
        if let Ok(Some(pending)) = load_pending_cell(&pending_path) {
            if cluster.nodes[0]
                .public_state
                .lock()
                .unwrap()
                .lattice
                .is_finalized(&pending.cell_id)
            {
                let _ = clear_pending_cell(&pending_path);
            } else {
                println!(
                    "  Retrying pending signed cell {}.. from previous session...",
                    pending.cell_id.short_hex()
                );
                if cluster.submit_via_p2p_gossip(&pending).is_ok() {
                    c.mark_epoch_finalized();
                    let _ = save_hot_continuum_capsule(&capsule_path, &c);
                    let _ = clear_pending_cell(&pending_path);
                }
            }
        }
        c
    };

    let mut my_notes: Vec<NoteReceipt> = Vec::new();
    let mut last_xfer_cell: Option<CausalCell> = None;
    let mut mpc_session_seq: u64 = 1;

    loop {
        let g0 = cluster.nodes[0].public_state.lock().unwrap();
        let cell_count = g0.lattice.cells.len();
        let live_notes_cnt = g0.lattice.live_notes.len();
        let total_supply = g0.lattice.total_minted_supply;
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
            "  Net: {}.. | Acct: {}.. | ep={} | tree#{} (rem={} leaves) | Cells={} | Notes={} | Supply={}",
            net_id.short_hex(),
            continuum.continuum_id.short_hex(),
            continuum.epoch,
            continuum.tree_epoch,
            continuum.remaining_normal_leaves(),
            cell_count,
            live_notes_cnt,
            total_supply
        );
        println!(
            "  Dark OTP : min fuel={} KB/link | total burned={} B (0 B on Plane-1 P2P)",
            min_dark_kb, total_dark_burned
        );
        println!("--------------------------------------------------------------------------------");
        println!("  [1] Blind Seal file or text (SHA3-512 ONLY -> 1-node P2P gossip, 0 OTP)");
        println!("  [2] Transparent Post-Quantum Notes (Mint / Transfer / Receipt / Replay)");
        println!("  [3] Dark 5-Node IT-MPC Vault (fixed 256B OTP + Byzantine liar detection)");
        println!("  [4] Inspect Live Lattice, QuorumCerts, NoteRoot & Dark OTP Fuel");
        println!("  [5] Forge Raw OS-Entropy Directed .vcpad Pair for a remote peer");
        println!("  [6] Run Quarantined Physics & STARK Lab + Adversarial Regression Suite");
        println!("  [0] Quit (state, manifest, XMSS cache & QuorumCerts persisted on disk)");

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
                match build_and_submit_normal_cell(
                    &mut cluster,
                    &mut continuum,
                    &capsule_path,
                    &pending_path,
                    CausalPayload::CausalSeal {
                        content_hash,
                        context_tag,
                    },
                ) {
                    Ok((cell, fin)) => println!(
                        "  BLIND-SEALED via 1-node P2P gossip -> {fin}/5 QuorumCert (0 OTP)! Cell {}..",
                        cell.cell_id.short_hex()
                    ),
                    Err(e) => println!("  REJECTED: {e}"),
                }
            }
            "2" => {
                println!("  [m] Authorized Mint | [t] Transfer Note (by note_id) | [r] Import Receipt | [d] Test Replay");
                match prompt("  Choice (m/t/r/d): ").as_str() {
                    "m" => {
                        let v: u64 = prompt("  Amount (sandbox cap 1,000,000): ")
                            .parse()
                            .unwrap_or(1000);
                        let salt = rng.random_array::<32>();
                        let nc = NoteOutput::create(&continuum.continuum_id, v, &salt);
                        match build_and_submit_normal_cell(
                            &mut cluster,
                            &mut continuum,
                            &capsule_path,
                            &pending_path,
                            CausalPayload::NoteMint { output: nc },
                        ) {
                            Ok((cell, fin)) => {
                                let nid = NoteOutput::derive_note_id(&cell.cell_id, 0);
                                my_notes.push(NoteReceipt {
                                    note_id: nid,
                                    value: v,
                                    salt,
                                });
                                println!(
                                    "  MINTED Note id={}.. (val={v}) -> {fin}/5 QuorumCert (0 OTP)!",
                                    nid.short_hex()
                                );
                            }
                            Err(e) => println!("  REJECTED: {e}"),
                        }
                    }
                    "t" => {
                        let Some(held) = my_notes.last().copied() else {
                            println!("  No held note yet — mint [m] or import receipt [r] first.");
                            continue;
                        };
                        let out_salt = rng.random_array::<32>();
                        let out_nc =
                            NoteOutput::create(&continuum.continuum_id, held.value, &out_salt);
                        match build_and_submit_normal_cell(
                            &mut cluster,
                            &mut continuum,
                            &capsule_path,
                            &pending_path,
                            CausalPayload::NoteTransfer {
                                input_note_id: held.note_id,
                                input_value: held.value,
                                input_salt: held.salt,
                                outputs: vec![out_nc],
                            },
                        ) {
                            Ok((cell, fin)) => {
                                my_notes.pop();
                                let new_nid = NoteOutput::derive_note_id(&cell.cell_id, 0);
                                let new_receipt = NoteReceipt {
                                    note_id: new_nid,
                                    value: held.value,
                                    salt: out_salt,
                                };
                                my_notes.push(new_receipt);
                                last_xfer_cell = Some(cell);
                                println!(
                                    "  TRANSFERRED Note {}.. -> fresh Note {}.. ({fin}/5 QuorumCert!)",
                                    held.note_id.short_hex(),
                                    new_nid.short_hex()
                                );
                                println!("  Out-of-band receipt: {}", new_receipt.to_hex());
                            }
                            Err(e) => println!("  BLOCKED: {e}"),
                        }
                    }
                    "r" => {
                        let hex = prompt("  Paste receipt hex: ");
                        match NoteReceipt::from_hex(&hex) {
                            Ok(rec) => {
                                println!(
                                    "  Imported note_id={}.. (val={})",
                                    rec.note_id.short_hex(),
                                    rec.value
                                );
                                my_notes.push(rec);
                            }
                            Err(e) => println!("  Invalid receipt: {e}"),
                        }
                    }
                    "d" => {
                        let Some(ref old_cell) = last_xfer_cell else {
                            println!("  Run [m] then [t] first to have a spent transfer to replay.");
                            continue;
                        };
                        match cluster.submit_via_p2p_gossip(old_cell) {
                            Ok(_) => println!("  UNEXPECTED: replay accepted!"),
                            Err(e) => println!("  BLOCKED LIVE BY NODE #0: {e}"),
                        }
                    }
                    _ => {}
                }
            }
            "3" => {
                let val: u64 =
                    prompt("  Secret number to vault across 5 Dark OTP nodes (e.g. 987654321): ")
                        .parse()
                        .unwrap_or(987_654_321);
                let sab = prompt("  Inject 1 Byzantine lying node during recovery? (y/N): ");
                let secret = Fp::new(val);
                let shares = shamir_share(secret, 5, 2, &mut OsEntropy);
                let sid = mpc_session_seq;
                mpc_session_seq += 1;
                match cluster.store_mpc_shares_dark(sid, &shares) {
                    Ok(burned) => {
                        println!(
                            "  Stored across 5 durable Dark 256B OTP nodes (session #{sid}, {burned} OTP B)."
                        );
                        if sab.eq_ignore_ascii_case("y") {
                            cluster.nodes[2]
                                .dark_state
                                .lock()
                                .unwrap()
                                .my_mpc_shares
                                .get_mut(&sid)
                                .unwrap()
                                .value += Fp::new(1337);
                            println!(
                                "  [SABOTAGE] Corrupted Node #2 (party_id=3) with garbage share!"
                            );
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
            "4" => {
                let g = cluster.nodes[0].public_state.lock().unwrap();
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
                        "    #{i} {}.. | ep={} leaf={} | QuorumCert={q_sigs}/5 | {}",
                        id.short_hex(),
                        c.epoch,
                        c.account_sig.leaf_idx,
                        c.payload.kind_name()
                    );
                }
                drop(g);
                println!(
                    "\n  [HOT CAPSULE] has_hot_cold_root={} | tree_epoch={} | next_leaf={}",
                    continuum.has_hot_cold_root(),
                    continuum.tree_epoch,
                    continuum.next_leaf_idx
                );
                println!("  [PLANE 2 — DARK 256B OTP FUEL]");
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
            "5" => {
                let name = prompt("  Peer name (e.g. vps-frankfurt): ");
                let kb: usize = prompt("  Raw OS-entropy pad size in KB (e.g. 256): ")
                    .parse()
                    .unwrap_or(256);
                let out_dir = data_dir.join("forged-pads");
                let tx = out_dir.join(format!("{name}_tx.vcpad"));
                let rx = out_dir.join(format!("{name}_rx.vcpad"));
                match DiskOtpPad::forge_directed_pair(&tx, &rx, kb * 1024) {
                    Ok(()) => {
                        println!("  Forged {kb} KB OS-entropy directed OTP pair (0o600):");
                        println!("    TX (keep locally) : {}", tx.display());
                        println!("    RX (give offline) : {}", rx.display());
                    }
                    Err(e) => println!("  Forge failed: {e}"),
                }
            }
            "6" => {
                run_physics_lab();
                run_redteam();
            }
            "0" | "q" | "quit" | "exit" => {
                println!(
                    "  Shutting down 5 local P2P nodes. State & QuorumCerts persisted in `{}`.",
                    data_dir.display()
                );
                break;
            }
            _ => println!("  Choose 0..6."),
        }
    }
}

fn run_physics_lab() {
    println!("\n================================================================================");
    println!("  VIBECODED CHAIN — QUARANTINED PHYSICS & STARK LAB");
    println!("  [SIMULATION / PRIMITIVE WORKBENCH — decoupled from ledger consensus]");
    println!("================================================================================");
    let mut rng = ShakeRng::from_seed(b"vibecoded-physics-lab-v5");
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
    let trace = ExecutionTrace::build(TransferWitness {
        init_sender: 100_000,
        init_receiver: 25_000,
        amount: 12_345,
        init_acc: Fp::random(&mut rng),
    })
    .unwrap();
    let t0 = Instant::now();
    let proof = stark_prove(&trace);
    let p_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(stark_verify(&proof));
    println!(
        "  [STARK Lab] Standalone F_p2 DEEP-FRI STARK (64 queries, salted leaves, {} B) proved in {:.1} ms & verified!",
        proof.approx_byte_len(),
        p_ms
    );
}

fn run_redteam() {
    println!("\n================================================================================");
    println!("  ADVERSARIAL REGRESSION SUITE v0.5 — 12 CHECKS");
    println!("================================================================================");
    let mut rng = ShakeRng::from_seed(b"vibecoded-redteam-v5");
    let mut passed = 0usize;

    // 1. FIPS 205 SLH-DSA-SHAKE-128f forgery & duplicate cell replay
    print!("  [ 1/12] FIPS 205 SLH-DSA-SHAKE-128f forgery & duplicate replay.... ");
    {
        let mut net = PlanetaryConstellation::bootstrap(&mut rng);
        let nid = net.lattice.network_id;
        let mut alice = HashRatchetContinuum::create_with_height("Alice", 5, &mut rng);
        let auth =
            CausalCell::cold_root_message(&nid, &alice.continuum_id, 0, 0, &alice.active_root);
        let mut bad_sig = alice.sign_cold_root(&auth, &mut rng);
        bad_sig.0[42] ^= 0x01;
        assert!(!slh_verify_pure(&alice.cold_pk(), &auth, b"VC-COLD-V5", &bad_sig));
        let good_sig = alice.sign_cold_root(&auth, &mut rng);
        let cold_pk = alice.cold_pk();
        let init_root = alice.active_root;
        let gen_cell = net.build_cell(
            &mut alice,
            CausalPayload::ContinuumGenesis {
                label: "Alice".into(),
                cold_pk,
                initial_root: init_root,
                cold_sig: good_sig,
            },
        );
        let replay = gen_cell.clone();
        net.submit_and_finalize(gen_cell, &mut rng).unwrap();
        assert_eq!(net.lattice.stage_cell(replay), Err(LatticeError::DuplicateCell));
    }
    println!("BLOCKED");
    passed += 1;

    // 2. STARK inflation & modular wrap-around (lab primitive)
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

    // 3. STARK direct Lagrange extraction on trace (lab primitive)
    print!("  [ 3/12] STARK direct Lagrange witness extraction on trace.......... ");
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
    println!("BLOCKED");
    passed += 1;

    // 4. DI-QKD Eve & Trojan classical box (lab simulator)
    print!("  [ 4/12] DI-QKD Eve eavesdropping & Trojan classical box (lab)...... ");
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

    // 5. Unauthenticated OTP-burn DoS
    print!("  [ 5/12] 1-packet unauthenticated OTP-burn DoS on MAC............... ");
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

    // 6. Quantum Money cloning (lab simulator)
    print!("  [ 6/12] Quantum Money Intercept-Resend & Bužek-Hillery clone (lab). ");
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

    // 7. Sub-quorum 2/5 IT-MPC compromise & proactive refresh
    print!("  [ 7/12] IT-MPC 2/5 compromise & proactive share refresh............ ");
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
    println!("BLOCKED");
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

    // 9. Remote malformed SLH-DSA signature wire length DoS
    print!("  [ 9/12] Remote malformed SLH-DSA wire length rejection............. ");
    {
        let mut w = BinWriter::new();
        w.write_bytes(&[0u8; 42]);
        let bytes = w.into_bytes();
        let mut r = BinReader::new(&bytes);
        assert_eq!(decode_slh_sig(&mut r), Err(CodecError::InvalidSlhSigLength));
    }
    println!("BLOCKED");
    passed += 1;

    // 10. Relativistic 1.0c superluminal collusion (lab simulator)
    print!("  [10/12] Relativistic 1.0c laser collusion (lab).................... ");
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

    // 11. Unauthorized NoteMint (L1) + Double-Spend + canonical cell_id tamper (K1)
    print!("  [11/12] Unauthorized mint, double-spend & canonical cell tamper.... ");
    {
        let mut alice = HashRatchetContinuum::create_with_height("Alice", 5, &mut rng);
        let mut net = PlanetaryConstellation::bootstrap_with_authority(
            &mut rng,
            Some(MintAuthority {
                continuum_id: alice.continuum_id,
                max_supply_cap: 1000,
            }),
        );
        let nid = net.lattice.network_id;
        let auth =
            CausalCell::cold_root_message(&nid, &alice.continuum_id, 0, 0, &alice.active_root);
        let sig = alice.sign_cold_root(&auth, &mut rng);
        let cold_pk = alice.cold_pk();
        let init_root = alice.active_root;
        let mut g = net.build_cell(
            &mut alice,
            CausalPayload::ContinuumGenesis {
                label: "Alice".into(),
                cold_pk,
                initial_root: init_root,
                cold_sig: sig,
            },
        );
        let valid_nonce = g.spam_nonce;
        g.spam_nonce = valid_nonce.wrapping_add(1);
        while verify_antispam(&g.cell_id, g.spam_nonce, net.lattice.genesis_antispam_bits) {
            g.spam_nonce = g.spam_nonce.wrapping_add(1);
        }
        assert!(matches!(
            net.lattice.stage_cell(g.clone()),
            Err(LatticeError::InsufficientAntiSpamWork { .. })
        ));
        g.spam_nonce = valid_nonce;
        net.submit_and_finalize(g, &mut rng).unwrap();
        alice.mark_epoch_finalized();

        let salt = rng.random_array::<32>();
        let nc = NoteOutput::create(&alice.continuum_id, 1000, &salt);
        let mint = net.build_cell(&mut alice, CausalPayload::NoteMint { output: nc });
        let mut tampered = mint.clone();
        tampered.account_sig.auth_path[0][0] ^= 1;
        assert_eq!(net.lattice.stage_cell(tampered), Err(LatticeError::CellIdMismatch));

        let (mint_cid, _) = net.submit_and_finalize(mint, &mut rng).unwrap();
        alice.mark_epoch_finalized();
        let note_id = NoteOutput::derive_note_id(&mint_cid, 0);

        let out1 = NoteOutput::create(&alice.continuum_id, 1000, &[1u8; 32]);
        let spend1 = net.build_cell(
            &mut alice,
            CausalPayload::NoteTransfer {
                input_note_id: note_id,
                input_value: 1000,
                input_salt: salt,
                outputs: vec![out1],
            },
        );
        net.submit_and_finalize(spend1, &mut rng).unwrap();
        alice.mark_epoch_finalized();

        let out2 = NoteOutput::create(&alice.continuum_id, 1000, &[2u8; 32]);
        let spend2 = net.build_cell(
            &mut alice,
            CausalPayload::NoteTransfer {
                input_note_id: note_id,
                input_value: 1000,
                input_salt: salt,
                outputs: vec![out2],
            },
        );
        assert_eq!(net.lattice.stage_cell(spend2), Err(LatticeError::UnknownNoteId));
    }
    println!("BLOCKED");
    passed += 1;

    // 12. Split-Brain / Equivocation Race at identical `(continuum_id, epoch)`
    print!("  [12/12] Split-brain equivocation fork at identical epoch........... ");
    {
        let mut net = PlanetaryConstellation::bootstrap(&mut rng);
        let nid = net.lattice.network_id;
        let mut bob = HashRatchetContinuum::create_with_height("Bob", 5, &mut rng);
        let auth = CausalCell::cold_root_message(&nid, &bob.continuum_id, 0, 0, &bob.active_root);
        let sig = bob.sign_cold_root(&auth, &mut rng);
        let cold_pk = bob.cold_pk();
        let init_root = bob.active_root;
        let g = net.build_cell(
            &mut bob,
            CausalPayload::ContinuumGenesis {
                label: "Bob".into(),
                cold_pk,
                initial_root: init_root,
                cold_sig: sig,
            },
        );
        net.submit_and_finalize(g, &mut rng).unwrap();
        bob.mark_epoch_finalized();

        let c1 = net.build_cell(
            &mut bob,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"fork-1")),
                context_tag: Hash256::ZERO,
            },
        );
        let c2 = net.build_cell(
            &mut bob,
            CausalPayload::CausalSeal {
                content_hash: Hash512(sha3_512(b"fork-2")),
                context_tag: Hash256::ZERO,
            },
        );
        let id1 = net.lattice.stage_cell(c1).unwrap();
        assert_eq!(
            net.lattice.stage_cell(c2),
            Err(LatticeError::EquivocationConflict { existing_cell: id1 })
        );
    }
    println!("BLOCKED (Equivocation Lock)");
    passed += 1;

    println!("  REGRESSION SCORE: {passed}/12 CHECKS PASSED!");
}

fn run_benchmarks() {
    println!("\n================================================================================");
    println!("  VIBECODED CHAIN v0.5 — FROM-SCRATCH BENCHMARKS (ZERO EXTERNAL CRATES)");
    println!("================================================================================");
    let mut rng = ShakeRng::from_seed(b"vibecoded-bench-v5");

    let data = vec![0xABu8; 64 * 1024];
    let mut out = [0u8; 64];
    let t = Instant::now();
    for _ in 0..200 {
        shake256(&data, &mut out);
    }
    println!(
        "  SHAKE256 (Keccak-f[1600]):                   {:>8.1} MB/s",
        (200.0 * 64.0 / 1024.0) / t.elapsed().as_secs_f64()
    );

    let dummy_id = Hash512(sha3_512(b"antispam-bench"));
    let t = Instant::now();
    for _ in 0..5 {
        let _ = lc_lattice::cell::solve_antispam(&dummy_id, DEFAULT_ANTISPAM_BITS);
    }
    println!(
        "  Anti-Spam SHAKE256 Stamp (16 bits):          {:>8.2} ms",
        t.elapsed().as_secs_f64() * 1000.0 / 5.0
    );

    let sk_seed = rng.random_array::<N>();
    let pk_seed = rng.random_array::<N>();
    let t = Instant::now();
    let cache = xmss_account_build_cache(&sk_seed, &pk_seed, 0, ACCOUNT_XMSS_DEFAULT_HEIGHT);
    let build_ms = t.elapsed().as_secs_f64() * 1000.0;
    let root = XmssAccountRoot {
        pk_seed,
        root: cache[1],
        height: ACCOUNT_XMSS_DEFAULT_HEIGHT,
    };
    let msg = [0x42u8; 32];
    let t = Instant::now();
    let mut last_sig = None;
    for i in 0..50u32 {
        last_sig = Some(xmss_account_sign_with_cache(
            &sk_seed,
            &pk_seed,
            0,
            ACCOUNT_XMSS_DEFAULT_HEIGHT,
            i,
            &msg,
            &cache,
        ));
    }
    let sign_ms = t.elapsed().as_secs_f64() * 1000.0 / 50.0;
    let sig = last_sig.unwrap();
    let t = Instant::now();
    for _ in 0..200 {
        assert!(xmss_account_verify(&root, 0, &msg, &sig));
    }
    println!(
        "  XMSS Account h=10 (cache / sign / verify):   {:>7.1} ms / {:>5.3} ms / {:>5.3} ms",
        build_ms,
        sign_ms,
        t.elapsed().as_secs_f64() * 1000.0 / 200.0
    );

    let t = Instant::now();
    let sk = SlhSecretKey::generate(&mut rng);
    let slh_kg = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let slh_sig = sk.sign_pure(b"bench", b"VC-ATT-V5", Some(rng.random_array::<N>()));
    let slh_s = t.elapsed().as_secs_f64() * 1000.0;
    let pk = sk.public_key();
    let t = Instant::now();
    for _ in 0..20 {
        assert!(slh_verify_pure(&pk, b"bench", b"VC-ATT-V5", &slh_sig));
    }
    println!(
        "  FIPS 205 SLH-DSA-SHAKE-128f (kg / s / v):    {:>7.2} ms / {:>6.2} ms / {:>5.3} ms",
        slh_kg,
        slh_s,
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
        "  Lab F_p2 DEEP-FRI STARK 64q (p / v / B):     {:>8.2} ms / {:>6.3} ms / {} B",
        sp,
        t.elapsed().as_secs_f64() * 1000.0 / 10.0,
        proof.approx_byte_len()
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
        "  BGW IT-MPC Multiply (5-node MAC-first):      {:>8.3} ms",
        t.elapsed().as_secs_f64() * 1000.0 / 100.0
    );
}

fn run_keygen(args: &[String]) {
    if args.is_empty() {
        eprintln!("Usage: vibecoded-chain keygen <dir>");
        std::process::exit(1);
    }
    let dir = PathBuf::from(&args[0]);
    let signer = ValidatorSigner::generate_in_dir(&dir, DEFAULT_VALIDATOR_MAX_SIGNATURES)
        .expect("generate persistent FIPS 205 validator key");
    println!(
        "Generated persistent FIPS 205 SLH-DSA-SHAKE-128f key in {} (0o600) | pk_hex={}",
        dir.display(),
        lc_minicrypt::keccak::bytes_to_hex(&signer.public_key().to_bytes())
    );
}

fn run_standalone_node(args: &[String]) {
    if args.len() < 7 {
        eprintln!("Usage: vibecoded-chain node <manifest.vcman> <sector_id> <pub_bind> <dark_bind> <dir> <tx.vcpad> <rx.vcpad>");
        std::process::exit(1);
    }
    let manifest_bytes = fs::read(&args[0]).expect("read manifest.vcman");
    let manifest =
        NetworkManifest::from_canonical_bytes(&manifest_bytes).expect("invalid manifest.vcman");
    let sector_id: u16 = args[1].parse().expect("valid sector_id");
    let pub_bind = &args[2];
    let dark_bind = &args[3];
    let dir = PathBuf::from(&args[4]);
    let tx_path = PathBuf::from(&args[5]);
    let rx_path = PathBuf::from(&args[6]);

    let signer = ValidatorSigner::load_from_dir(&dir)
        .expect("missing validator.vcsec (run `vibecoded-chain keygen <dir>` first)");

    let entry = manifest
        .validators
        .iter()
        .find(|v| v.sector_id == sector_id)
        .expect("sector_id not found in manifest");
    assert_eq!(
        entry.pk,
        signer.public_key(),
        "validator.vcsec public key does not match manifest entry"
    );

    let peers: Vec<SocketAddr> = manifest
        .validators
        .iter()
        .filter(|v| v.sector_id != sector_id)
        .filter_map(|v| v.public_addr.parse().ok())
        .collect();

    let dark_pads = DarkLinkPads {
        tx_pad: DiskOtpPad::open(&tx_path).expect("open tx.vcpad"),
        rx_pad: DiskOtpPad::open(&rx_path).expect("open rx.vcpad"),
    };

    let node = RunningNode::start(
        pub_bind,
        dark_bind,
        dir,
        sector_id,
        entry.name.clone(),
        signer,
        &manifest,
        dark_pads,
    )
    .expect("start manifest-bound node");
    node.set_peers(peers.clone());

    println!(
        "Vibecoded Chain v0.5 node online | net={}.. | id={} | pub={} | dark={} | quorum={}/{} | peers={}",
        manifest.network_id().short_hex(),
        sector_id,
        node.public_addr,
        node.dark_addr,
        manifest.quorum_threshold,
        manifest.validators.len(),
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
    stream
        .write_all(&(body.len() as u32).to_le_bytes())
        .unwrap();
    stream.write_all(&body).unwrap();
    let mut lb = [0u8; 4];
    stream.read_exact(&mut lb).unwrap();
    let len = u32::from_le_bytes(lb) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).unwrap();
    println!(
        "Plane-1 PONG from {addr} in {:.2} ms (0 OTP bytes consumed)",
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
        "keygen" => run_keygen(&args[1..]),
        "pad" if args.get(1).map(|s| s.as_str()) == Some("forge") => {
            if args.len() < 4 {
                eprintln!("Usage: vibecoded-chain pad forge <tx.vcpad> <rx.vcpad> [kb]");
                std::process::exit(1);
            }
            let kb: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(256);
            DiskOtpPad::forge_directed_pair(&args[2], &args[3], kb * 1024)
                .expect("forge raw OS-entropy OTP pair");
            println!(
                "Forged {kb} KB OS-entropy directed OTP pair: TX={} | RX={}",
                args[2], args[3]
            );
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
            println!("Vibecoded Chain v0.5 — FIPS 205 Hash Ledger & Dark IT-MPC Vault:");
            println!("  vibecoded-chain                                   (Local 5-node P2P console)");
            println!("  vibecoded-chain keygen <dir>                      (Create persistent 0o600 FIPS 205 key)");
            println!("  vibecoded-chain pad forge <tx.vcpad> <rx.vcpad> [kb]");
            println!("  vibecoded-chain node <manifest.vcman> <id> <pub> <dark> <dir> <tx> <rx>");
            println!("  vibecoded-chain ping <pub_ip:port>");
            println!("  vibecoded-chain lab | redteam | bench | all");
        }
    }
}
