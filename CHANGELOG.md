# Changelog

All notable changes to **Vibecoded Chain** are documented in this file.

## [v0.5.1] — 2026-12-11

### Consensus, Networking & Liveness
- **Automatic DAG synchronization & fork recovery:** Added periodic ID-set reconciliation (`SyncIdsReq` + byte-bounded `SyncFetchBatchReq <= 1.4 MiB`), losing-fork eviction upon competing `QuorumCert` import, WAL compaction, and ordered FIFO `PersistActor` durability.
- **Partition recovery & fork quiescence:** Bounded exponential re-gossip backoff settling to a 30s steady-state heartbeat plus immediate client re-submit re-gossip so long partitions heal automatically; stuck same-epoch split-brain forks quiesce cleanly without letting stale old-epoch cells silence the active epoch.
- **BFT quorum & DoS hardening:** Enforced strict Byzantine quorum intersection (`3q > 2n`), moved stateless SLH-DSA verification outside `public_state` lock, added bounded per-peer gossip workers, total frame read deadline (`1.5 s`), isolated validator connection pool, and capped `StatusResp` frontiers (`<= 32` tips + full digest).
- **Live personal multi-cell batching:** Validators now coalesce concurrent cells (`1..=64`) under a single FIPS 205 `SLH-DSA-SHAKE-128f` batch signature with Merkle inclusion proofs.

### Dark Plane (OTP + IT-MPC) & Persistence
- **Two-time-pad guard & exclusive locking:** Added `pair_id` headers to `.vcpad` files (refusing `tx.pair_id == rx.pair_id`), exclusive `flock` on pads and data directories, cursor-first fail-closed `fsync`, and open-time scrub.
- **Reliable headerless 256B frames:** Added durable exact-byte retries (`flush_pending_dark` / capped `abandon_pending_dark`), `req_seq`-bound replies, and MAC-before-burn verification where per-IP backoff throttles forward scans without locking out valid current-slot traffic.
- **WAL & log integrity:** Added header-length + body checksums to `consensus.vcwal` and `lattice.vclog`, separating torn/zero-tail truncation from fatal bitflip corruption.

### Account Wallet & CLI
- **Randomized XMSS & backup recovery:** Added secret-keyed 16-byte per-signature randomizers to account XMSS signatures, independent rollover leaf tracking, checksummed `operator.vckey` (`0o600`), quorum-verified `ContinuumStatusReq` for `ColdRootRecovery` after backup rollback, and missing-key guard (`W4`).
- **Crash-point hardening:** Automatically discards quorum-rejected `pending_cell.vcbin`, prunes phantom/spent note receipts from `wallet_notes.vcdb`, and cleans up interrupted first-boot directories before genesis.

### Verification
- Expanded automated release verification to **55 workspace tests** (including independent NIST ACVP FIPS 205 `tcId=98` SigVer KAT, all 11 RFC 8439 Poly1305 Appendix A.3 vectors, 2,000-iteration deep codec mutation fuzzer, 5-validator WAL chaos simulator, real 2-OS-process node tests, and real CLI crash/recovery tests) plus **12 adversarial checks**.

---

## [v0.5.0] — 2026-12-11

- Replaced custom hash-signature parameters with exact **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** (`2^64` signature capacity, ACVP KAT verified) and `h = 10` XMSS account trees with planned `TreeRollover` and Dark-MPC `ColdRootRecovery`.
- Replaced open `NoteMint` and overwriteable commitments with manifest-bound `network_id`, supply-capped minting, unique `note_id = SHA3-512(cell_id || index)`, and an incremental order-independent `NoteMerkleTrie`.
- Replaced plaintext-header Dark Plane frames with headerless 256-byte OTP + constant-time RFC 8439 Poly1305 frames.
- Added standalone multi-host CLI commands (`keygen`, `manifest init`, `pad forge`, `node`, `ping`) and quarantined `lab` modules (`STARK`, `DI-QKD`, `Quantum Money`, `Relativistic`) out of ledger consensus.

---

## [v0.4.0] — 2026-12-11

- Initial public open-source prototype: pure-Rust (`0` external crates) `Keccak-f[1600]`, hash-based signatures, `F_{p^2}` DEEP-FRI STARK lab, DI-QKD / Quantum Money / Relativistic physics workbench, BGW / Shamir IT-MPC over OTP, and interactive 5-node local console.
