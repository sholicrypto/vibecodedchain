# Vibecoded Chain

> **Early WIP ([`v0.5.1`](CHANGELOG.md), experimental & unaudited) — actively expanding.** Just vibecoding a post-quantum chain from scratch with **Google Neon** and **Claude Mythos** based on my very specific view of reality. **Telegram: [@sholi_software](https://t.me/sholi_software) · X: [@vibecoded_chain](https://x.com/vibecoded_chain)**
>
> **Disclaimer:** **No token exists and none has been created — this is just code on GitHub.**

### What This Is (In Plain English)

**Vibecoded Chain** is an experimental, from-scratch post-quantum hash ledger and multi-party custody vault built in pure Rust with **zero external crates**.

Instead of ERC-20 balances inside a Solidity smart contract behind elliptic-curve keys and a browser wallet, the core ledger uses **Transparent Post-Quantum Hash Notes** — independent `SHA3-512` bearer entries keyed by unique `note_id = SHA3-512(cell_id || index)` under a fixed Byzantine validator manifest (`3q > 2n`), with no Solidity, no EVM, no browser UI, no HTTP server, and no elliptic curves.

- **Zero external libraries:** 100% pure Rust standard library — zero third-party Cargo crates.
- **No cryptography based on algebraic hardness assumptions:** zero elliptic curves, RSA, lattices, pairings, or TLS. Public verification relies strictly on unstructured sponge hashing (NIST FIPS 202 `SHA3`/`SHAKE256` and NIST FIPS 205 `SLH-DSA-SHAKE-128f` / randomized `XMSS`). Finite-field arithmetic is used only for information-theoretic primitives (Shamir/BGW secret sharing, RFC 8439 Poly1305, and the standalone lab STARK), never for computational hardness assumptions.
- **Randomized one-time XMSS account leaves + MPC-shattered cold roots:** every account action consumes a strictly monotonic WOTS+ leaf from an `h = 10` XMSS tree (1,024 leaves; last 8 reserved for planned `TreeRollover`) with a secret-keyed 16-byte per-signature randomizer `r`. The cold `SLH-DSA` recovery key is Shamir-split across 5 Dark-Plane nodes and wiped from hot disk after genesis.
- **Live personal multi-cell batches, WAL safety & automatic DAG sync:** validators persist locks to a checksummed `consensus.vcwal` (`fsync`) strictly before signing, coalesce concurrent cells into `1..=64`-cell personal batches under a single FIPS 205 `SLH-DSA-SHAKE-128f` signature, reconcile missing finalized history automatically via ID-set sync (`<= 1.4 MiB` pages), and finalize under Byzantine quorum intersection `3q > 2n`.

---

## Architecture (`v0.5.1`)

| Layer | Purpose | Implemented Mechanics |
|---|---|---|
| **Plane 1 — Public Minicrypt P2P Mesh** *(0 OTP bytes)* | Transparent Post-Quantum Hash Notes (`NoteMint` with manifest supply cap, `NoteTransfer` by unique `note_id`), blind `SHA3-512` seals (`CausalSeal`), `TreeRollover`, `ColdRootRecovery` | Pure-binary bounded TCP codec, shared `NetworkManifest` (`network_id = SHAKE256("VC-NETWORK-MANIFEST-V5" \|\| canonical_bytes)`, strict `3q > 2n`), persistent `0o600` FIPS 205 validator keys with fail-closed `fsync` counter, checksummed torn-tail-safe `consensus.vcwal` (with boot/periodic compaction) + `lattice.vclog`, live personal `1..=64`-cell `BatchInclusionProof` sealer, automatic background ID-set reconciliation sync (`SyncIdsReq` + byte-bounded `SyncFetchBatchReq <= 1.4 MiB`) + gossip retry loop, bounded per-peer gossip workers, stateless crypto verification outside `public_state` lock, total frame deadline (`1.5 s`) + isolated validator connection pool, incremental order-independent `NoteMerkleTrie`, gasless `SHAKE256` anti-spam stamp (`16` bits normal / `22` bits genesis default; `12/12` in local interactive sandbox) |
| **Plane 2 — Dark 256B OTP Channel** | 5-node IT-MPC secret custody (detects 1 Byzantine liar out of 5 via unique Reed-Solomon decoding `2*agree > n + t`; `ColdRootRecovery` additionally verifies both `cold_pk` and `sk_prf` commitment), durable `mpc_shares.vcdb` (`0o600`) | Fixed 256-byte frames with **no plaintext header fields** (`[240B OTP ciphertext \|\| 16B RFC 8439 Poly1305]`, `r == 0` slot skip), exclusive `flock` on pads & data directories + `pair_id` two-time-pad rejection (`tx.pair_id != rx.pair_id`), cursor-first fail-closed `fsync` + open-time scrub, durable exact-byte retries in `call_dark` (`flush_pending_dark` / `abandon_pending_dark`, pending cleared before RX commit), `req_seq`-bound replies, MAC-before-burn verification where per-IP backoff throttles forward scans **without ever locking out legitimate current-slot frames**, durable receiver dedup cache, pluggable `EntropySource` trait (`OsEntropy` `/dev/urandom` on commodity PCs; hardware QRNG/QKD ready) |
| **Quarantined `lab`** *(decoupled from consensus)* | Standalone cryptographic & physics simulation workbench | Experimental `F_{p^2}` DEEP-FRI STARK IOP (`64` FRI queries at `rho = 1/16`, Johnson-bound query soundness target `~2^-128`, 31-bit sender & receiver range checks, trace blinding + 16B leaf salts; not full formal ZK yet), 2-qubit density-matrix DI-QKD simulator (`QuantumBellSource` trait), software Wiesner Quantum Money + Bužek-Hillery cloner, Relativistic commitment simulator (`\|dt\| < d/c`, non-finite `NaN` rejected) |

---

## Cryptographic Specification Notes

- **NIST FIPS 205 (`SLH-DSA-SHAKE-128f`):** Exact FIPS 205 `SLH-DSA-SHAKE-128f` (NIST Security Category 1: `16`-byte internal tree hashes, `32`-byte public keys, `17,088`-byte signatures, `2^64` signature capacity), verified bit-for-bit against official NIST ACVP KeyGen (`tcId=31`), deterministic internal SigGen (`tcId=136`), and independent external pure-interface SigVer (`tcId=98`) KAT vectors. Ledger IDs, note IDs, and transcripts use 256/512-bit FIPS 202 `SHA3`/`SHAKE256`; those wider digest sizes do not apply to `SLH-DSA-SHAKE-128f`'s internal 16-byte tree nodes.
- **Randomized Account XMSS Trees (`h = 10`):** Accounts reuse the exact FIPS 205 WOTS+ and XMSS primitives with a secret-keyed 16-byte per-signature randomizer `r` (preventing `2^64` chosen-message birthday collisions on the 16-byte WOTS+ message digest), disk-cached public tree nodes (`.xmsscache`), pre-sign `fsync` (with parent-directory `fsync`) of the monotonic leaf counter, and `pending_cell.vcbin` exact-byte retries paired with `DryRunReq`.
- **RFC 8439 Poly1305:** Constant-time 26-bit limb implementation (zero lookup tables, zero secret-dependent branches), verified against RFC 8439 Section 2.5.2 and **all 11 Appendix A.3 test vectors (#1–#11)**, authenticating fixed-length `seq_le \|\| ciphertext` (248 bytes).

---

## Workspace Crates (`0` external crates)

- `crates/lc-minicrypt` — `Keccak-f[1600]` (`SHA3-256`, `SHA3-512`, `SHAKE256`, FIPS 202 KATs), `EntropySource` trait + fail-closed `OsEntropy` (`/dev/urandom`) + `ShakeRng`, Goldilocks `Fp` / `Fp2` + radix-2 NTT, `SHAKE256` Merkle trees, exact NIST FIPS 205 `SLH-DSA-SHAKE-128f` & randomized XMSS account trees, standalone lab `F_{p^2}` DEEP-FRI STARK IOP.
- `crates/lc-quantum` — Constant-time RFC 8439 Poly1305 (all A.3 vectors), single-use `OtpTape`, software quantum-state simulator, `QuantumBellSource` trait, DI-QKD & Wiesner Quantum Money lab modules.
- `crates/lc-spacetime` — BGW / Shamir IT-MPC over `EntropySource` & OTP links, Reed-Solomon unique-decoding Byzantine reconstruction (`2*agree > n + t`), proactive share refresh, lab relativistic commitments & decentralized quantum vault simulator.
- `crates/lc-lattice` — `NetworkManifest` (`3q > 2n`, supply cap, genesis notes), incremental `NoteMerkleTrie`, canonical `CausalCell` (`note_id`, randomized XMSS auth, personal `BatchInclusionProof`), leaderless `CausalLattice` state machine with losing-fork eviction & monotone `QuorumCert` import.
- `crates/lc-wire` — Strict canonical binary codec + 2,000-iteration deep mutation fuzzer, exclusive-locked `DiskOtpPad` (`flock` + `pair_id` + headerless 256B Poly1305), fail-closed `ValidatorSigner`, header+body-checksummed torn-tail-safe `ConsensusWal` & `LatticeLog`, multi-threaded two-plane TCP daemon with ordered FIFO `PersistActor`, live personal batching & automatic ID-set sync, 5-validator WAL chaos simulator.
- `crates/lc-cli` — `vibecoded-chain` binary (`shell`, `keygen`, `manifest init`, `pad forge`, `node`, `ping`, `lab`, `redteam`, `bench`, `all`) + real 2-OS-process Plane-1 + Plane-2 integration test.

---

## Verification Suite (Implemented & Covered by Tests)

All **55 workspace unit/integration tests** and **12 adversarial regression checks** pass in `--release` with zero warnings and zero external crates:

- **Cryptographic KATs:** NIST FIPS 202 (short + 1M-byte long vectors), NIST ACVP FIPS 205 `SLH-DSA-SHAKE-128f` KeyGen (`tcId=31`), internal SigGen (`tcId=136`), and independent external SigVer (`tcId=98`), RFC 8439 Poly1305 Section 2.5.2 + all 11 Appendix A.3 vectors (#1–#11).
- **Consensus, Fork Recovery & Persistence:** Live 5-node minority equivocation -> automatic ID-set sync -> losing-fork eviction -> full WAL reboot test; long-partition (`>30s`) steady-state heartbeat + client re-submit recovery test; stale old-epoch signed-cell non-interference test; stuck split-brain fork quiescence & orphan dedup test (`N1`); partial sync-page error durability flush test (`N2`); incremental page-by-page sync rejecting fake 100k-ID peer on page 1 (`N3`); 36-cell (`> 2.5 MiB`) byte-bounded sync + bounded `StatusResp` (`<= 32` tips + full `frontier_digest`); Byzantine unrequested-ID sync peer rejection test; live multi-cell personal batching test (`count > 1`); K3 3-restart safety test; 5-validator WAL chaos simulator (including 4-vs-1 fork + WAL restart); header-length bitflip fatal rejection vs torn/zero-tail truncation test; exclusive data-directory `flock` test; real **2-OS-process** `vibecoded-chain node` test; real **CLI backup-restore `ColdRootRecovery` & missing-key guard** OS test (`W1`/`W4`); and real **CLI crash-point recovery** OS test (quorum-rejected pending discard, phantom note pruning, and interrupted first-boot cleanup).
- **Ledger, Account & MPC Rules:** Byzantine `3q > 2n` manifest rejection (`3/5` & `2/3` rejected), duplicate validator public key & unsorted manifest decode rejection, unauthorized mint / `GenesisExceedsSupplyCap` / `SupplyCapExceeded` rejection, `note_id` uniqueness, canonical `cell_id`, duplicate-sector `QuorumCert` rejection & monotone `QuorumCert` import under Byzantine `batch_seq` reuse, randomized XMSS tamper rejection, independent rollover leaf counter, checksummed `operator.vckey`, `TreeRollover`, post-reboot `cold_pk`+`sk_prf`-verified `ColdRootRecovery`, MPC duplicate `party_id` & unique-decoding checks, STARK sender & receiver mod-`p` wraparound rejection, lab relativistic `NaN` rejection.
- **Networking & Dark Plane:** 1-byte Slowloris frame-deadline termination test, 40 offline `call_dark` calls burning strictly 1 TX slot + fail-closed mismatch check + `flush_pending_dark`/`abandon_pending_dark` recovery test (`N5`), 50-frame live Dark Plane junk flood with 10/10 legitimate calls succeeding immediately (`req_seq` verified), `flock` exclusive pad lock + crash-wipe scrub test, 2,000-iteration multi-strategy codec mutation fuzzer (`SubmitCell`, `GossipAttestation`, `SyncFetchBatchResp`, `SyncIdsResp`, `StatusResp`, `ContinuumStatusResp`, `DarkWireMessage`).

---

## Quick Start

```bash
# Build & run all 55 unit, KAT, chaos-simulator, fuzzer, CLI-recovery, and 2-process OS tests
cargo test --workspace --release

# Launch the interactive 5-node local P2P console (includes TreeRollover & ColdRootRecovery)
cargo run --release

# Run the quarantined lab, 12-check adversarial suite, and benchmarks
cargo run --release -- all
```

### Standalone Multi-Host Validator Commands

> **CRITICAL:** Every bidirectional Dark Plane link requires **TWO independent `pad forge` pairs** (`c2s` for client→node and `s2c` for node→client). Passing both halves of a single pair into one `node` is a two-time pad and is rejected at startup (`SamePairIdTwoTimePad`).

```bash
# 1. Generate persistent 0o600 FIPS 205 validator keypairs (one dir per validator)
vibecoded-chain keygen ./node0

# 2. Build a shared Byzantine manifest (3*q > 2*n)
vibecoded-chain manifest init ./manifest.vcman 4 \
  "0,V0,<PK0_HEX>,10.0.0.1:9101,10.0.0.1:9201" \
  "1,V1,<PK1_HEX>,10.0.0.2:9101,10.0.0.2:9201" \
  "2,V2,<PK2_HEX>,10.0.0.3:9101,10.0.0.3:9201" \
  "3,V3,<PK3_HEX>,10.0.0.4:9101,10.0.0.4:9201" \
  "4,V4,<PK4_HEX>,10.0.0.5:9101,10.0.0.5:9201"

# 3. Forge TWO independent directed OS-entropy OTP pairs per Dark Plane link
vibecoded-chain pad forge n0_c2s_tx.vcpad n0_c2s_rx.vcpad 256
vibecoded-chain pad forge n0_s2c_tx.vcpad n0_s2c_rx.vcpad 256
# Give n0_s2c_tx.vcpad + n0_c2s_rx.vcpad to node0; keep n0_c2s_tx.vcpad + n0_s2c_rx.vcpad on operator client.

# 4. Start a manifest-bound validator node
vibecoded-chain node ./manifest.vcman 0 0.0.0.0:9101 0.0.0.0:9201 ./node0 n0_s2c_tx.vcpad n0_c2s_rx.vcpad

# 5. Probe Plane 1 status (consumes 0 OTP bytes)
vibecoded-chain ping <IP>:9101
```

---

## Benchmarks (Single-Core Release, `v0.5.1`, Zero External Crates)

| Primitive | Measured Performance |
|---|---|
| `SHAKE256` (`Keccak-f[1600]`) | ~166 MB/s |
| Gasless Anti-Spam Stamp (16-bit `SHAKE256`) | ~35.9 ms |
| Randomized XMSS Account Tree `h = 10` (cache build / sign / verify) | ~345 ms / 0.18 ms / 0.16 ms |
| NIST FIPS 205 `SLH-DSA-SHAKE-128f` (keygen / sign / verify) | ~2.7 ms / 63.2 ms / 3.76 ms |
| Lab `F_{p^2}` DEEP-FRI STARK (`64` queries, salted leaves: prove / verify / size) | ~112.1 ms / 10.6 ms / 383 KB |
| BGW IT-MPC Multiply (5-node MAC-before-burn) | ~0.024 ms |

---

## Threat-Model Honesty & Current Limitations

This is an experimental, unaudited `v0.5.1` prototype — **do not store real value on it**:

- **Commodity PC randomness vs. information-theoretic secrecy:** On a standard computer, `OsEntropy` and `.vcpad` forging read `/dev/urandom` (a computational OS CSPRNG). True information-theoretic secrecy for OTP channels and Shamir MPC requires plugging a hardware QRNG or DI-QKD device into the `EntropySource` trait and exchanging pads physically.
- **Hot key & backup custody:** Past burned XMSS leaves are dead and the cold recovery key is Shamir-shattered across Dark-Plane nodes, **but** the active unspent XMSS seed still resides in `operator.vckey` (`0o600`) on disk until spent or rolled over. Restoring `operator.vckey` from a backup risks double-signing a leaf and MUST be followed by `ColdRootRecovery`. Keep `.vcpad` recovery pads on separate media from `operator.vckey`.
- **Dark Plane metadata (not DPI-invisible):** Dark frames have **no plaintext header fields**, but fixed 256-byte TCP packets on a dedicated port remain identifiable to network observers by packet size and timing.
- **Transparent notes & lab STARK status:** Ledger notes expose `public_value` on-chain (`note_id` prevents overwrites and double-spends without hiding amounts). The lab STARK is a soundness-tested DEEP-FRI IOP prototype — its `final_acc` is a 64-bit Goldilocks demo accumulator and `C(x)`/FRI layers are not independently blinded, so it is **not** full formal zero-knowledge yet.
- **In-memory state & fixed validator set (`v0.5.1`):** Finalized cells and `QuorumCert`s (~70 KB/cell at `q=4`) are currently kept in RAM (suitable for devnet/experimental scale; disk-paged cert archives & snapshots are planned for `v0.6`). Validator rotation and `QuorumAbortCert` are deferred beyond `v0.5.1`; an equivocating wallet that double-signs an epoch without reaching quorum locks only its own continuum.
- **Hardware & platform caveats:** Overwriting `.vcpad` bytes with zeros does not physically erase NAND flash on Copy-on-Write filesystems / SSDs (use `tmpfs` / RAM-disk for hot pads); `/dev/urandom`, `0o600` creation modes, and `flock` target Unix/macOS/Linux; constant-time CPU side-channel testing (`dudect`) and formal external cryptographic audit have not been performed.
- **Quantum & relativistic modules are software labs:** `vibecoded-chain lab` simulates quantum states and relativistic light cones in software and is completely decoupled from ledger consensus.

---

**Follow development:** Telegram [@sholi_software](https://t.me/sholi_software) · X [@vibecoded_chain](https://x.com/vibecoded_chain)
