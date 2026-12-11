//! Vibecoded Chain v0.5.1 — Post-Quantum FIPS 205 Hash-Based Ledger & Dark IT-MPC Vault.
//!
//! 0 external crates | 0 browsers | 0 HTTP | 0 JSON | 0 TLS | 0 elliptic curves/lattices.
//!
//! Architecture:
//!   Plane 1 (Public Minicrypt P2P Gossip, 0 OTP burned):
//!     - NIST FIPS 205 `SLH-DSA-SHAKE-128f` validator signatures + XMSS (`h=10`) account trees.
//!     - Manifest-bound (`network_id = SHAKE256(manifest)`), fixed validator set (`3q > 2n`).
//!     - Transparent Post-Quantum Hash Notes keyed by unique `note_id = SHA3-512(cell_id || idx)`.
//!   Plane 2 (Dark Fixed 256B OTP Buckets):
//!     - 5-Node Byzantine-Checked IT-MPC Vault & Durable Cold-Root Custody (`mpc_shares.vcdb`).
//!   Quarantined `lab`: Software DI-QKD / Quantum Money / Relativistic / STARK workbench.

use lc_lattice::cell::{
    CausalCell, CausalPayload, DEFAULT_ANTISPAM_BITS, NoteOutput, NoteReceipt, verify_antispam,
};
use lc_lattice::consensus::LatticeError;
use lc_lattice::continuum::HashRatchetContinuum;
use lc_lattice::manifest::{MintAuthority, NetworkManifest, ValidatorEntry};
use lc_lattice::network::PlanetaryConstellation;
use lc_minicrypt::entropy::{OsEntropy, ShakeRng};
use lc_minicrypt::field::{Fp, GOLDILOCKS_MODULUS, lagrange_eval};
use lc_minicrypt::keccak::{Hash256, Hash512, sha3_512, shake256};
use lc_minicrypt::slh_dsa::{
    ACCOUNT_XMSS_DEFAULT_HEIGHT, N, SLH_PK_BYTES, SlhPublicKey, SlhSecretKey, slh_verify_pure,
    xmss_account_build_cache, xmss_account_sign_with_cache, xmss_account_verify, XmssAccountRoot,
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
use lc_wire::codec::{BinReader, BinWriter, CodecError, PublicWireMessage, decode_slh_sig};
use lc_wire::p2p::{
    DarkLinkPads, LiveLocalCluster, RunningNode, read_public_packet, write_public_packet,
};
use lc_wire::store::{
    DEFAULT_VALIDATOR_MAX_SIGNATURES, DiskOtpPad, ValidatorSigner, clear_pending_cell,
    clear_pending_rollover_tree, load_hot_continuum_capsule, load_pending_cell,
    load_pending_rollover_tree, load_wallet_notes, save_hot_continuum_capsule, save_pending_cell,
    save_pending_rollover_tree, save_wallet_notes,
};
use std::env;
use std::fs;
use std::io::{self, Write};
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

/// Derives a continuum-scoped Dark MPC session ID (`>= 2^63`) for cold-root chunk `idx` (`W4`),
/// preventing a new operator from ever colliding with or overwriting another continuum's cold shares!
fn cold_root_session_id(cid: &Hash512, idx: u64) -> u64 {
    let base = u64::from_le_bytes(cid.0[0..8].try_into().unwrap()) | (1u64 << 63);
    base.wrapping_add(idx)
}

/// Finalizes a pending cell if it already reached finality on the cluster (`H-NEW-3` / `W2`).
/// Strictly idempotent: `install_new_tree_at_epoch` only advances when `tree_epoch < new_tree_epoch`,
/// and normal `epoch` sets `max(pending.epoch + 1)` so a crash NEVER double-increments `epoch`!
fn finalize_pending_in_wallet(
    continuum: &mut HashRatchetContinuum,
    capsule_path: &Path,
    pending_path: &Path,
    pending_tree_path: &Path,
    pending: &CausalCell,
) -> Result<(), String> {
    if matches!(
        pending.payload,
        CausalPayload::TreeRollover { .. } | CausalPayload::ColdRootRecovery { .. }
    ) {
        if let Ok(Some((tree, init_leaf, post_epoch))) = load_pending_rollover_tree(pending_tree_path)
        {
            if continuum.tree_epoch < tree.new_tree_epoch {
                continuum.install_new_tree_at_epoch(tree, init_leaf, post_epoch);
            }
        } else {
            continuum.epoch = continuum.epoch.max(pending.epoch + 1);
        }
        let _ = clear_pending_rollover_tree(pending_tree_path);
    } else {
        continuum.epoch = continuum.epoch.max(pending.epoch + 1);
    }
    save_hot_continuum_capsule(capsule_path, continuum)
        .map_err(|e| format!("capsule post-commit save: {e}"))?;
    let _ = clear_pending_cell(pending_path);
    Ok(())
}

/// Prunes phantom or already-spent note receipts from `wallet_notes.vcdb` (for example, after a
/// crash between persisting `wallet_notes.vcdb` and `pending_cell.vcbin`, or after a quorum-rejected
/// pending cell is discarded). Keeps any receipt that is either live on `>= n - q + 1` nodes OR
/// corresponds to an output of an active `pending_cell.vcbin` still awaiting finality.
fn prune_phantom_notes(
    cluster: &LiveLocalCluster,
    notes: &mut Vec<NoteReceipt>,
    pending_path: &Path,
    notes_path: &Path,
) {
    if notes.is_empty() {
        return;
    }
    let mut pending_out_ids: Vec<Hash512> = Vec::new();
    if let Ok(Some(p)) = load_pending_cell(pending_path) {
        match &p.payload {
            CausalPayload::NoteMint { .. } => {
                pending_out_ids.push(NoteOutput::derive_note_id(&p.cell_id, 0));
            }
            CausalPayload::NoteTransfer { outputs, .. } => {
                for idx in 0..outputs.len() {
                    pending_out_ids.push(NoteOutput::derive_note_id(&p.cell_id, idx as u32));
                }
            }
            _ => {}
        }
    }
    let n = cluster.manifest.validators.len();
    let q = cluster.manifest.quorum_threshold;
    let min_agree = n.saturating_sub(q).saturating_add(1).max(1);
    let before = notes.len();
    notes.retain(|rec| {
        if pending_out_ids.contains(&rec.note_id) {
            return true;
        }
        let live_cnt = cluster
            .nodes
            .iter()
            .filter(|node| {
                node.public_state
                    .lock()
                    .unwrap()
                    .lattice
                    .live_notes
                    .contains_key(&rec.note_id)
            })
            .count();
        live_cnt >= min_agree
    });
    if notes.len() != before {
        persist_notes(notes_path, notes);
    }
}

/// Checks if a cluster directory already has committed (`lattice.vclog`) or staged (`consensus.vcwal`)
/// chain history beyond the 8-byte file magic headers.
fn dir_has_committed_or_staged_chain_state(data_dir: &Path) -> bool {
    for i in 0..16 {
        let sdir = data_dir.join(format!("sector-{i}"));
        if !sdir.exists() {
            continue;
        }
        let log_len = fs::metadata(sdir.join("lattice.vclog"))
            .map(|m| m.len())
            .unwrap_or(0);
        let wal_len = fs::metadata(sdir.join("consensus.vcwal"))
            .map(|m| m.len())
            .unwrap_or(0);
        if log_len > 8 || wal_len > 8 {
            return true;
        }
    }
    false
}

/// Cleans incomplete bootstrap artifacts left behind when the very first launch was killed (`kill -9`)
/// before any cell was staged/finalized and before `operator.vckey` was written.
fn cleanup_incomplete_first_boot(data_dir: &Path) {
    for rel in [
        "manifest.vcman",
        "pending_cell.vcbin",
        "pending_tree.vcsec",
        "wallet_notes.vcdb",
        ".cluster.vclock",
    ] {
        let _ = fs::remove_file(data_dir.join(rel));
    }
    let _ = fs::remove_dir_all(data_dir.join("dark-pads"));
    for i in 0..16 {
        let sdir = data_dir.join(format!("sector-{i}"));
        if sdir.exists() {
            let _ = fs::remove_dir_all(sdir);
        }
    }
}

/// Reconciles an on-disk `pending_cell.vcbin` safely (`H8` / `H-NEW-3` / `N4`):
/// - If already durably finalized -> advances wallet state and clears pending.
/// - If `>= q` validators definitively reject it in dry-run (and it is not finalized) -> clears the
///   unviable invalid cell so a crash between `save_pending_cell` and `dry_run_check_quorum` NEVER
///   permanently bricks the wallet!
/// - Otherwise retries exact signed bytes via P2P gossip (preserving pending on timeout/transport err).
///
/// Returns `Ok(true)` if a pending cell finalized and updated wallet state, `Ok(false)` if no viable
/// pending cell remains (clear to proceed), or `Err(reason)` if a viable pending cell is still pending.
#[allow(clippy::too_many_arguments)]
fn reconcile_pending_cell(
    cluster: &mut LiveLocalCluster,
    continuum: &mut HashRatchetContinuum,
    capsule_path: &Path,
    pending_path: &Path,
    pending_tree_path: &Path,
    notes: &mut Vec<NoteReceipt>,
    notes_path: &Path,
) -> Result<bool, String> {
    let prev = match load_pending_cell(pending_path) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(false),
        Err(e) => return Err(format!("corrupt pending_cell.vcbin: {e}")),
    };

    let already_fin = cluster
        .nodes
        .iter()
        .any(|n| n.is_durably_finalized(&prev.cell_id));
    if already_fin {
        finalize_pending_in_wallet(
            continuum,
            capsule_path,
            pending_path,
            pending_tree_path,
            &prev,
        )?;
        prune_phantom_notes(cluster, notes, pending_path, notes_path);
        return Ok(true);
    }

    // Quorum dry-run check BEFORE retrying: if `>= q` validators definitively reject this unfinalized
    // cell, it can mathematically NEVER reach a QuorumCert, so clearing it is safe and prevents
    // permanent wallet lockup after a crash between `save_pending_cell` and dry-run completion!
    if let Err((true, reason)) = cluster.dry_run_check_quorum(&prev) {
        let finalized_now = cluster
            .nodes
            .iter()
            .any(|n| n.is_durably_finalized(&prev.cell_id))
            || reason.contains("DuplicateCell");
        if finalized_now {
            finalize_pending_in_wallet(
                continuum,
                capsule_path,
                pending_path,
                pending_tree_path,
                &prev,
            )?;
            prune_phantom_notes(cluster, notes, pending_path, notes_path);
            return Ok(true);
        }
        let _ = clear_pending_cell(pending_path);
        let _ = clear_pending_rollover_tree(pending_tree_path);
        prune_phantom_notes(cluster, notes, pending_path, notes_path);
        println!(
            "  Cleared quorum-rejected pending cell {}.. ({reason}).",
            prev.cell_id.short_hex()
        );
        return Ok(false);
    }

    if prev.epoch >= continuum.epoch {
        match cluster.submit_via_p2p_gossip(&prev) {
            Ok(_fin) => {
                finalize_pending_in_wallet(
                    continuum,
                    capsule_path,
                    pending_path,
                    pending_tree_path,
                    &prev,
                )?;
                prune_phantom_notes(cluster, notes, pending_path, notes_path);
                return Ok(true);
            }
            Err(e) => {
                return Err(format!(
                    "previous pending cell {}.. still unfinalized (kept on disk to prevent equivocation): {e}",
                    prev.cell_id.short_hex()
                ));
            }
        }
    }
    Ok(false)
}

/// Checks if a pending cell exists and tries to resolve/retry it cleanly (`H8` / `H-NEW-3` / `N4`).
/// Returns `Ok(())` only when NO unresolved pending cell blocks submitting a new epoch!
#[allow(clippy::too_many_arguments)]
fn resolve_existing_pending_cell(
    cluster: &mut LiveLocalCluster,
    continuum: &mut HashRatchetContinuum,
    capsule_path: &Path,
    pending_path: &Path,
    pending_tree_path: &Path,
    notes: &mut Vec<NoteReceipt>,
    notes_path: &Path,
) -> Result<(), String> {
    if reconcile_pending_cell(
        cluster,
        continuum,
        capsule_path,
        pending_path,
        pending_tree_path,
        notes,
        notes_path,
    )? {
        return Err(
            "previously pending cell finalized and wallet state synced — please re-submit your new action."
                .into(),
        );
    }
    Ok(())
}

/// Reserve-before-sign + fsync + pending-cell outbox builder for XMSS accounts (`K4` / `H8` / `N6` / `W3`).
/// Order is strictly:
///   1) reserve & fsync `next_leaf_idx`
///   2) sign cell
///   3) persist output note receipt (`W3`) -> persist `pending_cell.vcbin` (`N6`) BEFORE ANY network send!
///   4) quorum dry-run check (only clears pending if `>= q` nodes definitively reject!)
///   5) gossip to cluster; never clears pending on timeout/transport failure!
#[allow(clippy::too_many_arguments)]
fn build_and_submit_normal_cell(
    cluster: &mut LiveLocalCluster,
    continuum: &mut HashRatchetContinuum,
    capsule_path: &Path,
    pending_path: &Path,
    pending_tree_path: &Path,
    notes: &mut Vec<NoteReceipt>,
    notes_path: &Path,
    output_note_salt: Option<(u64, [u8; 32])>,
    payload: CausalPayload,
) -> Result<(CausalCell, usize), String> {
    resolve_existing_pending_cell(
        cluster,
        continuum,
        capsule_path,
        pending_path,
        pending_tree_path,
        notes,
        notes_path,
    )?;

    let net_id = cluster.manifest.network_id();
    let mut past_cone = cluster.fetch_frontier()?;
    past_cone.truncate(32); // M1: never exceed 32 parents
    let leaf = continuum
        .reserve_normal_leaf()
        .map_err(|e| format!("account leaf reserve failed: {e:?}"))?;
    // CRITICAL: fsync reserved `next_leaf_idx` to disk BEFORE computing any signature!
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

    // W3 + N6: Persist output note salt FIRST, then persist signed `pending_cell.vcbin`
    // STRICTLY BEFORE sending a single byte of `cell` onto the network!
    let mut added_note_id = None;
    if let Some((val, salt)) = output_note_salt {
        let nid = NoteOutput::derive_note_id(&cell.cell_id, 0);
        if !notes.iter().any(|n| n.note_id == nid) {
            notes.push(NoteReceipt {
                note_id: nid,
                value: val,
                salt,
            });
            persist_notes(notes_path, notes);
            added_note_id = Some(nid);
        }
    }
    save_pending_cell(pending_path, &cell).map_err(|e| format!("pending save: {e}"))?;

    // Quorum dry-run: only safe to discard pending if `>= q` validators definitively reject!
    if let Err((quorum_rejected, reason)) = cluster.dry_run_check_quorum(&cell) {
        if quorum_rejected {
            let _ = clear_pending_cell(pending_path);
            if let Some(nid) = added_note_id {
                notes.retain(|n| n.note_id != nid);
                persist_notes(notes_path, notes);
            }
            return Err(reason);
        }
        return Err(format!(
            "{reason} (pending cell preserved on disk; < quorum rejections)"
        ));
    }

    match cluster.submit_via_p2p_gossip(&cell) {
        Ok(fin) => {
            continuum.epoch = continuum.epoch.max(cell.epoch + 1);
            save_hot_continuum_capsule(capsule_path, continuum)
                .map_err(|e| format!("capsule post-commit save: {e}"))?;
            let _ = clear_pending_cell(pending_path);
            Ok((cell, fin))
        }
        Err(e) => {
            // H8: NEVER delete `pending_cell.vcbin` on timeout or transport error!
            // Keep exact bytes on disk so retries never equivocate the epoch.
            Err(format!("{e} (pending cell preserved on disk for exact-byte retry)"))
        }
    }
}

fn persist_notes(path: &Path, notes: &[NoteReceipt]) {
    let tuples: Vec<(Hash512, u64, [u8; 32])> =
        notes.iter().map(|n| (n.note_id, n.value, n.salt)).collect();
    if let Err(e) = save_wallet_notes(path, &tuples) {
        eprintln!("  WARNING: failed to save {}: {e}", path.display());
    }
}

/// Interactive Console: Local 5-Node FIPS 205 Manifest-Bound P2P Mesh + Dark IT-MPC Vault.
fn run_sovereign_console(data_dir: &Path) {
    println!("================================================================================");
    println!("  VIBECODED CHAIN v0.5.1 — FIPS 205 P2P LEDGER + XMSS ACCOUNTS + DARK IT-MPC");
    println!("  Plane 1: SLH-DSA-SHAKE-128f 4/5 Quorum (0 OTP) | Plane 2: Dark 256B OTP");
    println!("  Zero Browser | Zero HTTP | Zero TLS | Zero Gas | Transparent Hash Notes");
    println!("================================================================================");
    println!("  Booting 5 local P2P TCP nodes in `{}`...", data_dir.display());

    let mut rng = ShakeRng::from_os();
    let capsule_path = data_dir.join("operator.vckey");
    let pending_path = data_dir.join("pending_cell.vcbin");
    let pending_tree_path = data_dir.join("pending_tree.vcsec");
    let notes_path = data_dir.join("wallet_notes.vcdb");

    // W4: Refuse to create a brand-new operator inside an already-initialized cluster directory
    // whose `operator.vckey` is missing — prevents silently orphaning/clobbering existing state!
    // Exception: if a prior very-first boot was killed (`kill -9`) before ANY cell was staged or
    // finalized (`0` WAL/log records) and before `operator.vckey` was written, safely clean up the
    // incomplete bootstrap files so the folder is not left permanently unusable.
    if !capsule_path.exists()
        && (data_dir.join("manifest.vcman").exists() || data_dir.join("sector-0").exists())
    {
        if dir_has_committed_or_staged_chain_state(data_dir) {
            eprintln!(
                "ERROR: `{}` already contains an initialized chain, but `{}` is missing.",
                data_dir.display(),
                capsule_path.display()
            );
            eprintln!("Restore your operator.vckey backup (then run [7]->c ColdRootRecovery) or pass a fresh `--dir`.");
            std::process::exit(1);
        } else {
            eprintln!(
                "  Detected interrupted first-time initialization in `{}` (0 staged/finalized cells); cleaning incomplete files...",
                data_dir.display()
            );
            cleanup_incomplete_first_boot(data_dir);
        }
    }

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

    let mut cluster = match LiveLocalCluster::spawn_with_config(
        data_dir,
        256 * 1024,
        Vec::new(),
        mint_auth,
        12,
        12,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: failed to boot 5-node P2P cluster: {e}");
            std::process::exit(1);
        }
    };
    // N5: Flush any persisted pending Dark Plane frames from a previous crash before new calls!
    cluster.flush_all_pending_dark();
    let net_id = cluster.manifest.network_id();

    let mut my_notes: Vec<NoteReceipt> = match load_wallet_notes(&notes_path) {
        Ok(list) => list
            .into_iter()
            .map(|(note_id, value, salt)| NoteReceipt {
                note_id,
                value,
                salt,
            })
            .collect(),
        Err(e) => {
            eprintln!(
                "  WARNING: failed to load {} ({e}); starting with empty note list",
                notes_path.display()
            );
            Vec::new()
        }
    };

    let mut continuum = if let Some(mut c) = fresh_operator.take() {
        let frontier = match cluster.fetch_frontier() {
            Ok(f) => f,
            Err(e) => {
                eprintln!("ERROR: status over Plane 1 failed: {e}");
                std::process::exit(1);
            }
        };
        let auth =
            CausalCell::cold_root_message(&net_id, &c.continuum_id, 0, 0, &c.active_root);
        let cold_sig = c.sign_cold_root(&auth, &mut rng);
        let cold_pk = c.cold_pk();
        let label = c.label.clone();

        let cold_chunks = c.extract_cold_root_chunks_and_wipe().unwrap();
        let mut cold_burned = 0usize;
        for (idx, chunk) in cold_chunks.into_iter().enumerate() {
            let shares = shamir_share(chunk, 5, 2, &mut OsEntropy);
            let sid = cold_root_session_id(&c.continuum_id, idx as u64);
            match cluster.store_mpc_shares_dark(sid, &shares) {
                Ok(b) => cold_burned += b,
                Err(e) => {
                    eprintln!("ERROR: failed to shatter cold root chunk #{idx} over Dark Plane: {e}");
                    std::process::exit(1);
                }
            }
        }

        let leaf = c.reserve_normal_leaf().unwrap();
        assert_eq!(leaf, 0);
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
        // Save pending genesis cell BEFORE saving hot capsule so crash recovery can always retry!
        if let Err(e) = save_pending_cell(&pending_path, &cell) {
            eprintln!("ERROR: save pending genesis cell: {e}");
            std::process::exit(1);
        }
        if let Err(e) = save_hot_continuum_capsule(&capsule_path, &c) {
            eprintln!("ERROR: save hot capsule: {e}");
            std::process::exit(1);
        }
        let fin_nodes = match cluster.submit_via_p2p_gossip(&cell) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("ERROR: genesis submission failed (preserved in pending_cell.vcbin): {e}");
                std::process::exit(1);
            }
        };
        c.epoch = c.epoch.max(1);
        if let Err(e) = save_hot_continuum_capsule(&capsule_path, &c) {
            eprintln!("ERROR: post-genesis hot capsule save: {e}");
            std::process::exit(1);
        }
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
        // Reconcile any persisted pending cell (finalize / discard quorum-rejected / retry exact bytes)!
        match reconcile_pending_cell(
            &mut cluster,
            &mut c,
            &capsule_path,
            &pending_path,
            &pending_tree_path,
            &mut my_notes,
            &notes_path,
        ) {
            Ok(true) => println!("  Synced previously pending cell on startup."),
            Ok(false) => {}
            Err(e) => eprintln!("  WARNING: startup pending-cell check: {e}"),
        }
        // Prune any phantom/already-spent note receipts left by a crash before `pending_cell.vcbin` save!
        prune_phantom_notes(&cluster, &mut my_notes, &pending_path, &notes_path);
        // W1: Detect backup restore behind on-chain state and advise immediate ColdRootRecovery!
        if let Ok((true, onchain_ep, onchain_tree, _)) =
            cluster.fetch_continuum_status(&c.continuum_id)
        {
            if onchain_ep > c.epoch || onchain_tree > c.tree_epoch {
                println!(
                    "  WARNING: Local operator.vckey (ep={}, tree#{}) is behind on-chain state (ep={}, tree#{}).",
                    c.epoch, c.tree_epoch, onchain_ep, onchain_tree
                );
                println!("  If you restored from backup, run [7] -> c (ColdRootRecovery) before signing normal cells!");
            }
        }
        c
    };

    let mut last_xfer_cell: Option<CausalCell> = None;
    let mut mpc_session_seq: u64 = cluster.nodes[0]
        .dark_state
        .lock()
        .unwrap()
        .my_mpc_shares
        .keys()
        .copied()
        .filter(|&k| k < (1u64 << 63))
        .max()
        .map(|m| m + 1)
        .unwrap_or(1);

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
        println!("  [5] Forge Raw OS-Entropy Directed .vcpad Pairs (c2s + s2c) for a remote peer");
        println!("  [6] Run Quarantined Physics & STARK Lab + Adversarial Regression Suite");
        println!("  [7] Account Key Management (Planned TreeRollover / ColdRootRecovery)");
        println!("  [0] Quit (state, manifest, notes, XMSS cache & QuorumCerts persisted on disk)");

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
                    &pending_tree_path,
                    &mut my_notes,
                    &notes_path,
                    None,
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
                            &pending_tree_path,
                            &mut my_notes,
                            &notes_path,
                            Some((v, salt)),
                            CausalPayload::NoteMint { output: nc },
                        ) {
                            Ok((cell, fin)) => {
                                let nid = NoteOutput::derive_note_id(&cell.cell_id, 0);
                                let rec = NoteReceipt {
                                    note_id: nid,
                                    value: v,
                                    salt,
                                };
                                println!(
                                    "  MINTED Note id={}.. (val={v}) -> {fin}/5 QuorumCert (0 OTP)!",
                                    nid.short_hex()
                                );
                                println!("  Receipt (persisted in wallet_notes.vcdb): {}", rec.to_hex());
                            }
                            Err(e) => println!("  REJECTED: {e}"),
                        }
                    }
                    "t" => {
                        prune_phantom_notes(&cluster, &mut my_notes, &pending_path, &notes_path);
                        let Some(held) = my_notes.last().copied() else {
                            println!("  No live held note yet — mint [m] or import receipt [r] first.");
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
                            &pending_tree_path,
                            &mut my_notes,
                            &notes_path,
                            Some((held.value, out_salt)),
                            CausalPayload::NoteTransfer {
                                input_note_id: held.note_id,
                                input_value: held.value,
                                input_salt: held.salt,
                                outputs: vec![out_nc],
                            },
                        ) {
                            Ok((cell, fin)) => {
                                my_notes.retain(|n| n.note_id != held.note_id);
                                persist_notes(&notes_path, &my_notes);
                                let new_nid = NoteOutput::derive_note_id(&cell.cell_id, 0);
                                let new_receipt = NoteReceipt {
                                    note_id: new_nid,
                                    value: held.value,
                                    salt: out_salt,
                                };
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
                                persist_notes(&notes_path, &my_notes);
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
                let raw_name = prompt("  Peer name (alphanumeric/-/_ only, e.g. vps-frankfurt): ");
                let name: String = raw_name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if name.is_empty() {
                    println!("  Invalid peer name.");
                    continue;
                }
                let kb_str = prompt("  Raw OS-entropy pad size per direction in KB (e.g. 256): ");
                let Ok(kb) = kb_str.parse::<usize>() else {
                    println!("  Invalid KB number.");
                    continue;
                };
                let Some(pad_bytes) = kb.checked_mul(1024) else {
                    println!("  Pad size overflow.");
                    continue;
                };
                if kb == 0 {
                    println!("  Size must be >= 1 KB.");
                    continue;
                }
                let out_dir = data_dir.join("forged-pads");
                let c2s_tx = out_dir.join(format!("{name}_c2s_tx.vcpad"));
                let c2s_rx = out_dir.join(format!("{name}_c2s_rx.vcpad"));
                let s2c_tx = out_dir.join(format!("{name}_s2c_tx.vcpad"));
                let s2c_rx = out_dir.join(format!("{name}_s2c_rx.vcpad"));
                if [&c2s_tx, &c2s_rx, &s2c_tx, &s2c_rx].iter().any(|p| p.exists()) {
                    println!("  Refusing to overwrite existing .vcpad files for `{name}`.");
                    continue;
                }
                match DiskOtpPad::forge_directed_pair(&c2s_tx, &c2s_rx, pad_bytes)
                    .and_then(|()| DiskOtpPad::forge_directed_pair(&s2c_tx, &s2c_rx, pad_bytes))
                {
                    Ok(()) => {
                        println!("  Forged TWO independent {kb} KB OS-entropy directed OTP pairs (0o600):");
                        println!("    Client TX / Server RX : {} | {}", c2s_tx.display(), c2s_rx.display());
                        println!("    Server TX / Client RX : {} | {}", s2c_tx.display(), s2c_rx.display());
                    }
                    Err(e) => println!("  Forge failed: {e}"),
                }
            }
            "6" => {
                run_physics_lab();
                run_redteam();
            }
            "7" => {
                // H-NEW-3: Refuse rollover/recovery while a pending cell exists (prevents equivocation!)
                if let Err(e) = resolve_existing_pending_cell(
                    &mut cluster,
                    &mut continuum,
                    &capsule_path,
                    &pending_path,
                    &pending_tree_path,
                    &mut my_notes,
                    &notes_path,
                ) {
                    println!("  {e}");
                    continue;
                }
                println!("  [r] Planned TreeRollover (reserved leaf) | [c] ColdRootRecovery (Dark MPC)");
                match prompt("  Choice (r/c): ").as_str() {
                    "r" => {
                        let prepared = continuum
                            .prepare_next_tree(ACCOUNT_XMSS_DEFAULT_HEIGHT, &mut rng)
                            .expect("prepare next XMSS tree");
                        let leaf = match continuum.reserve_rollover_leaf() {
                            Ok(l) => l,
                            Err(e) => {
                                println!("  Rollover reserve failed: {e:?}");
                                continue;
                            }
                        };
                        save_hot_continuum_capsule(&capsule_path, &continuum).unwrap();
                        let past = match cluster.fetch_frontier() {
                            Ok(p) => p,
                            Err(e) => {
                                println!("  Fetch frontier failed: {e}");
                                continue;
                            }
                        };
                        let payload = CausalPayload::TreeRollover {
                            new_root: prepared.new_root,
                        };
                        let dig = CausalCell::compute_signing_digest(
                            &net_id,
                            &past,
                            &continuum.continuum_id,
                            continuum.epoch,
                            continuum.tree_epoch,
                            leaf,
                            &payload.digest(),
                        );
                        let sig = continuum.sign_reserved_leaf(leaf, &dig);
                        let mut cell = CausalCell {
                            network_id: net_id,
                            cell_id: CausalCell::compute_cell_id(&dig, &sig),
                            past_cone: past,
                            continuum_id: continuum.continuum_id,
                            epoch: continuum.epoch,
                            tree_epoch: continuum.tree_epoch,
                            payload,
                            account_sig: sig,
                            spam_nonce: 0,
                        };
                        cell.stamp_antispam(cluster.manifest.min_antispam_bits);
                        // N6 + W2: Persist pending tree seed & pending cell STRICTLY BEFORE network send!
                        let post_epoch = cell.epoch + 1;
                        save_pending_rollover_tree(&pending_tree_path, &prepared, 0, post_epoch)
                            .unwrap();
                        save_pending_cell(&pending_path, &cell).unwrap();
                        if let Err((quorum_rejected, reason)) = cluster.dry_run_check_quorum(&cell)
                        {
                            if quorum_rejected {
                                let _ = clear_pending_cell(&pending_path);
                                let _ = clear_pending_rollover_tree(&pending_tree_path);
                            }
                            println!("  Rollover dry-run rejected: {reason}");
                            continue;
                        }
                        match cluster.submit_via_p2p_gossip(&cell) {
                            Ok(fin) => {
                                continuum.install_new_tree_at_epoch(prepared, 0, post_epoch);
                                save_hot_continuum_capsule(&capsule_path, &continuum).unwrap();
                                let _ = clear_pending_cell(&pending_path);
                                let _ = clear_pending_rollover_tree(&pending_tree_path);
                                println!(
                                    "  TREE ROLLOVER finalized ({fin}/5)! Now on tree_epoch={} (1016 fresh leaves).",
                                    continuum.tree_epoch
                                );
                            }
                            Err(e) => println!(
                                "  Rollover pending ({e}); cell + new tree seed preserved on disk for exact-byte retry."
                            ),
                        }
                    }
                    "c" => {
                        // W1: Query live on-chain `(expected_epoch, tree_epoch)` so ColdRootRecovery
                        // succeeds even right after restoring an older `operator.vckey` backup!
                        let (target_epoch, target_tree_epoch) =
                            match cluster.fetch_continuum_status(&continuum.continuum_id) {
                                Ok((true, onchain_ep, onchain_tree, _)) => {
                                    (onchain_ep, onchain_tree + 1)
                                }
                                Ok((false, _, _, _)) => {
                                    println!("  Continuum is not registered on-chain yet.");
                                    continue;
                                }
                                Err(e) => {
                                    println!("  Failed to query live continuum status: {e}");
                                    continue;
                                }
                            };
                        let mut rec_chunks = Vec::with_capacity(8);
                        let mut failed = false;
                        for idx in 0..8u64 {
                            let sid = cold_root_session_id(&continuum.continuum_id, idx);
                            match cluster.pull_and_verify_mpc_secret(sid) {
                                Ok((ch, _, _)) => rec_chunks.push(ch),
                                Err(e) => {
                                    println!("  Dark MPC recovery failed on chunk #{idx}: {e:?}");
                                    failed = true;
                                    break;
                                }
                            }
                        }
                        if failed {
                            continue;
                        }
                        let cold_pk = continuum.cold_pk();
                        let cold_prf_hash = continuum.cold_prf_hash();
                        let cold_sk = match HashRatchetContinuum::reconstruct_cold_sk_verified_full(
                            &rec_chunks,
                            &cold_pk,
                            Some(&cold_prf_hash),
                        ) {
                            Ok(sk) => sk,
                            Err(e) => {
                                println!("  Cold key verification failed: {e}");
                                continue;
                            }
                        };
                        let prepared = continuum
                            .prepare_tree_for_epoch(
                                target_tree_epoch,
                                ACCOUNT_XMSS_DEFAULT_HEIGHT,
                                &mut rng,
                            )
                            .expect("prepare recovery tree");
                        let auth = CausalCell::cold_root_message(
                            &net_id,
                            &continuum.continuum_id,
                            target_epoch,
                            prepared.new_tree_epoch,
                            &prepared.new_root,
                        );
                        let cold_sig = cold_sk.sign_pure(
                            &auth,
                            b"VC-COLD-V5",
                            Some(rng.random_array::<N>()),
                        );
                        drop(cold_sk);
                        let past = match cluster.fetch_frontier() {
                            Ok(p) => p,
                            Err(e) => {
                                println!("  Fetch frontier failed: {e}");
                                continue;
                            }
                        };
                        let payload = CausalPayload::ColdRootRecovery {
                            new_root: prepared.new_root,
                            cold_sig,
                        };
                        let dig = CausalCell::compute_signing_digest(
                            &net_id,
                            &past,
                            &continuum.continuum_id,
                            target_epoch,
                            prepared.new_tree_epoch,
                            0,
                            &payload.digest(),
                        );
                        let sig = HashRatchetContinuum::sign_recovery_leaf0(&prepared, &dig);
                        let mut cell = CausalCell {
                            network_id: net_id,
                            cell_id: CausalCell::compute_cell_id(&dig, &sig),
                            past_cone: past,
                            continuum_id: continuum.continuum_id,
                            epoch: target_epoch,
                            tree_epoch: prepared.new_tree_epoch,
                            payload,
                            account_sig: sig,
                            spam_nonce: 0,
                        };
                        cell.stamp_antispam(cluster.manifest.min_antispam_bits);
                        // N6 + W2: Persist pending recovery tree & pending cell BEFORE any network send!
                        let post_epoch = target_epoch + 1;
                        save_pending_rollover_tree(&pending_tree_path, &prepared, 1, post_epoch)
                            .unwrap();
                        save_pending_cell(&pending_path, &cell).unwrap();
                        if let Err((quorum_rejected, reason)) = cluster.dry_run_check_quorum(&cell)
                        {
                            if quorum_rejected {
                                let _ = clear_pending_cell(&pending_path);
                                let _ = clear_pending_rollover_tree(&pending_tree_path);
                            }
                            println!("  ColdRootRecovery dry-run rejected: {reason}");
                            continue;
                        }
                        match cluster.submit_via_p2p_gossip(&cell) {
                            Ok(fin) => {
                                continuum.install_new_tree_at_epoch(prepared, 1, post_epoch);
                                save_hot_continuum_capsule(&capsule_path, &continuum).unwrap();
                                let _ = clear_pending_cell(&pending_path);
                                let _ = clear_pending_rollover_tree(&pending_tree_path);
                                println!(
                                    "  COLD ROOT RECOVERY finalized ({fin}/5)! Now on ep={} tree_epoch={} & cold key wiped.",
                                    continuum.epoch,
                                    continuum.tree_epoch
                                );
                            }
                            Err(e) => println!(
                                "  ColdRootRecovery pending ({e}); cell + recovery tree seed preserved on disk for retry."
                            ),
                        }
                    }
                    _ => {}
                }
            }
            "0" | "q" | "quit" | "exit" => {
                println!(
                    "  Shutting down 5 local P2P nodes. State & QuorumCerts persisted in `{}`.",
                    data_dir.display()
                );
                break;
            }
            _ => println!("  Choose 0..7."),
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

    // 2. STARK inflation & modular wrap-around (sender + receiver mod-p wraparound — lab primitive)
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
        // Receiver mod-p wraparound (`init_receiver = p - 10`) MUST also be rejected!
        assert!(
            ExecutionTrace::build(TransferWitness {
                init_sender: 100,
                init_receiver: GOLDILOCKS_MODULUS - 10,
                amount: 50,
                init_acc: Fp::new(77),
            })
            .is_err()
        );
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

    let mut peers: Vec<SocketAddr> = Vec::new();
    for v in &manifest.validators {
        if v.sector_id == sector_id {
            continue;
        }
        match v.public_addr.parse::<SocketAddr>() {
            Ok(sa) => peers.push(sa),
            Err(e) => eprintln!(
                "WARNING: skipping unparseable peer addr `{}` for sector #{}: {e}",
                v.public_addr, v.sector_id
            ),
        }
    }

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

fn parse_hex_32(hex: &str) -> Result<[u8; SLH_PK_BYTES], String> {
    if hex.len() != SLH_PK_BYTES * 2 {
        return Err(format!(
            "expected {} hex chars for SLH-DSA public key, got {}",
            SLH_PK_BYTES * 2,
            hex.len()
        ));
    }
    let mut out = [0u8; SLH_PK_BYTES];
    for i in 0..SLH_PK_BYTES {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid hex byte at offset {i}"))?;
    }
    Ok(out)
}

fn parse_hex_64(hex: &str) -> Result<[u8; 64], String> {
    if hex.len() != 128 {
        return Err(format!(
            "expected 128 hex chars for continuum_id, got {}",
            hex.len()
        ));
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid hex byte at offset {i}"))?;
    }
    Ok(out)
}

fn run_manifest_init(args: &[String]) {
    if args.len() < 3 {
        eprintln!("Usage: vibecoded-chain manifest init <out.vcman> <quorum> [--mint <continuum_id_hex>,<max_supply_cap>] <id,name,pk_hex,pub_addr,dark_addr>...");
        std::process::exit(1);
    }
    let out_path = PathBuf::from(&args[0]);
    if out_path.exists() {
        eprintln!("Refusing to overwrite existing {}", out_path.display());
        std::process::exit(1);
    }
    let quorum: usize = args[1].parse().expect("valid quorum integer");
    let mut mint_authority: Option<MintAuthority> = None;
    let mut validators = Vec::new();
    let mut i = 2usize;
    while i < args.len() {
        if args[i] == "--mint" {
            let spec = args.get(i + 1).expect("missing value after --mint");
            let parts: Vec<&str> = spec.split(',').collect();
            if parts.len() != 2 {
                eprintln!("--mint expects `<128-hex-continuum_id>,<max_supply_cap>`");
                std::process::exit(1);
            }
            let cid = Hash512(parse_hex_64(parts[0]).expect("valid 128-char continuum_id hex"));
            let cap: u64 = parts[1].parse().expect("valid max_supply_cap u64");
            mint_authority = Some(MintAuthority {
                continuum_id: cid,
                max_supply_cap: cap,
            });
            i += 2;
            continue;
        }
        let spec = &args[i];
        let parts: Vec<&str> = spec.split(',').collect();
        if parts.len() != 5 {
            eprintln!("Each validator spec must be `id,name,pk_hex,pub_addr,dark_addr` (got `{spec}`)");
            std::process::exit(1);
        }
        let sector_id: u16 = parts[0].parse().expect("valid sector_id");
        let pk_bytes = parse_hex_32(parts[2]).expect("valid 64-char pk_hex");
        validators.push(ValidatorEntry {
            sector_id,
            name: parts[1].to_string(),
            pk: SlhPublicKey::from_bytes(&pk_bytes),
            public_addr: parts[3].to_string(),
            dark_addr: parts[4].to_string(),
        });
        i += 1;
    }
    let manifest = NetworkManifest::new(validators, quorum, Vec::new(), mint_authority)
        .expect("invalid manifest (remember Byzantine quorum requires 3*q > 2*n)");
    fs::write(&out_path, manifest.canonical_bytes()).expect("write manifest.vcman");
    println!(
        "Created {} | net_id={}.. | quorum={}/{} | mint_auth={}",
        out_path.display(),
        manifest.network_id().short_hex(),
        manifest.quorum_threshold,
        manifest.validators.len(),
        mint_authority.is_some()
    );
}

fn run_public_ping(args: &[String]) {
    if args.is_empty() {
        eprintln!("Usage: vibecoded-chain ping <public_ip:port>");
        std::process::exit(1);
    }
    let addr: SocketAddr = args[0].parse().expect("valid ip:port");
    let t0 = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    write_public_packet(&mut stream, &PublicWireMessage::StatusReq).expect("send StatusReq");
    match read_public_packet(&mut stream).expect("read StatusResp") {
        PublicWireMessage::StatusResp {
            network_id,
            sector_id,
            sector_name,
            finalized_count,
            note_state_root,
            ..
        } => {
            println!(
                "Plane-1 PONG from {addr} in {:.2} ms (0 OTP) | net={}.. | sector=#{sector_id} ({sector_name}) | finalized={finalized_count} | note_root={}..",
                t0.elapsed().as_secs_f64() * 1000.0,
                network_id.short_hex(),
                note_state_root.short_hex()
            );
        }
        other => {
            eprintln!("Unexpected ping reply from {addr}: {other:?}");
            std::process::exit(1);
        }
    }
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
        "manifest" if args.get(1).map(|s| s.as_str()) == Some("init") => {
            run_manifest_init(&args[2..]);
        }
        "pad" if args.get(1).map(|s| s.as_str()) == Some("forge") => {
            if args.len() < 4 {
                eprintln!("Usage: vibecoded-chain pad forge <tx.vcpad> <rx.vcpad> [kb]");
                std::process::exit(1);
            }
            let tx_p = PathBuf::from(&args[2]);
            let rx_p = PathBuf::from(&args[3]);
            if tx_p == rx_p {
                eprintln!("Refusing to forge TX and RX pads to the exact same path");
                std::process::exit(1);
            }
            if tx_p.exists() || rx_p.exists() {
                eprintln!("Refusing to overwrite existing .vcpad file (pass fresh paths)");
                std::process::exit(1);
            }
            let kb: usize = match args.get(4) {
                Some(s) => s.parse().unwrap_or_else(|_| {
                    eprintln!("Invalid pad size in KB: `{s}`");
                    std::process::exit(1);
                }),
                None => 256,
            };
            let Some(pad_bytes) = kb.checked_mul(1024) else {
                eprintln!("Pad size overflow: {kb} KB");
                std::process::exit(1);
            };
            if kb == 0 {
                eprintln!("Pad size must be >= 1 KB");
                std::process::exit(1);
            }
            DiskOtpPad::forge_directed_pair(&tx_p, &rx_p, pad_bytes)
                .expect("forge raw OS-entropy OTP pair");
            println!(
                "Forged {kb} KB OS-entropy directed OTP pair (0o600): TX={} | RX={}",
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
            println!("Vibecoded Chain v0.5.1 — FIPS 205 Hash Ledger & Dark IT-MPC Vault:");
            println!("  vibecoded-chain                                        (Local 5-node P2P console)");
            println!("  vibecoded-chain keygen <dir>                           (Create persistent 0o600 FIPS 205 key)");
            println!("  vibecoded-chain manifest init <out.vcman> <q> <id,name,pk,pub,dark>...");
            println!("  vibecoded-chain pad forge <tx.vcpad> <rx.vcpad> [kb]   (Forge 1 directed pair; use 2 pairs/link!)");
            println!("  vibecoded-chain node <manifest.vcman> <id> <pub> <dark> <dir> <s2c_tx.vcpad> <c2s_rx.vcpad>");
            println!("  vibecoded-chain ping <pub_ip:port>");
            println!("  vibecoded-chain lab | redteam | bench | all");
        }
    }
}
