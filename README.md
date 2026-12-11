# Vibecoded Chain

> **Early WIP (`v0.5`, experimental & unaudited) — actively expanding.** Just vibecoding a post-quantum chain from scratch with **Google Neon** based on my very specific view of reality. **Telegram: [@sholi_software](https://t.me/sholi_software)**
>
> **Disclaimer:** **No token exists and none has been created — this is just code on GitHub.**

### What This Is (In Plain English)

**Vibecoded Chain** is an experimental, from-scratch post-quantum hash ledger and multi-party custody vault built in pure Rust with **zero external crates**.

Instead of ERC-20 balances inside a Solidity smart contract behind elliptic-curve keys and a browser wallet, the core ledger uses **Transparent Post-Quantum Hash Notes** — independent `SHA3-512` bearer entries keyed by unique `note_id = SHA3-512(cell_id || index)` under a fixed validator manifest, with no Solidity, no EVM, no browser UI, no HTTP server, and no elliptic curves.

- **Zero external libraries:** 100% pure Rust standard library — zero third-party Cargo crates.
- **No cryptography based on algebraic hardness assumptions:** zero elliptic curves, RSA, lattices, pairings, or TLS. Public verification relies strictly on unstructured sponge hashing (NIST FIPS 202 `SHA3`/`SHAKE256` and NIST FIPS 205 `SLH-DSA-SHAKE-128f` / `XMSS`). Finite-field arithmetic is used only for information-theoretic primitives (Shamir/BGW secret sharing, RFC 8439 Poly1305, and the standalone lab STARK), never for computational hardness assumptions.
- **One-time XMSS account leaves + MPC-shattered cold roots:** every account transaction consumes a strictly monotonic one-time WOTS+ leaf from an `h = 10` XMSS tree (1,024 leaves; last 8 reserved for planned `TreeRollover`). The cold `SLH-DSA` recovery key is Shamir-split across 5 Dark-Plane nodes and wiped from hot disk after genesis.
- **WAL-backed leaderless personal batches:** each validator persists locks to `consensus.vcwal` (`fsync`) strictly before signing, seals its own `1..=64`-cell personal batch with a single FIPS 205 `SLH-DSA-SHAKE-128f` signature, and verifies finality from `q` distinct validators (`2q > n`).

---

## Architecture (`v0.5`)

| Layer | Purpose | Implemented Mechanics |
|---|---|---|
| **Plane 1 — Public Minicrypt P2P Mesh** *(0 OTP bytes)* | Transparent Post-Quantum Hash Notes (`NoteMint` with manifest supply cap, `NoteTransfer` by unique `note_id`), blind `SHA3-512` seals (`CausalSeal`), `TreeRollover`, `ColdRootRecovery` | Pure-binary bounded TCP codec, shared `NetworkManifest` (`network_id = SHA3-256(manifest)`, `2q > n`), persistent `0o600` FIPS 205 validator keys with `fsync` signature counter, write-ahead log (`consensus.vcwal`) + append-only `lattice.vclog`, unified personal `BatchInclusionProof` finality (`1..=64` cells per signature), incremental order-independent `NoteMerkleTrie`, gasless `SHAKE256` anti-spam stamp (heavier for `ContinuumGenesis`), bounded worker pools (`200 ms` first-byte timeout, per-IP limits) |
| **Plane 2 — Dark 256B OTP Channel** | 5-node Byzantine-checked IT-MPC secret custody, durable cold-root recovery shares (`mpc_shares.vcdb`, `0o600`) | Fixed 256-byte frames with **no plaintext header fields** (`[240B OTP ciphertext || 16B RFC 8439 Poly1305]`, `r == 0` slot skip), MAC-before-burn verification, sender `fsync`-before-send with exact-byte retries (100 offline retries consume 1 slot), receiver dedup cache + 32-slot forward resync window + exponential backoff, pluggable `EntropySource` trait (`OsEntropy` `/dev/urandom` on commodity PCs; hardware QRNG/QKD ready) |
| **Quarantined `lab`** *(decoupled from consensus)* | Standalone cryptographic & physics simulation workbench | Blinded `F_{p^2}` DEEP-FRI STARK (`64` FRI queries -> `2^-128` provable Johnson-bound query error at `rho = 1/16`, per-leaf 16B Merkle salts), 2-qubit density-matrix DI-QKD simulator (`QuantumBellSource` trait), software Wiesner Quantum Money + Bužek-Hillery cloner, Relativistic commitment simulator (`|dt| < d/c`) |

---

## Cryptographic Specification Notes

- **NIST FIPS 205 (`SLH-DSA-SHAKE-128f`):** Validator and cold-recovery keys implement exact FIPS 205 `SLH-DSA-SHAKE-128f` (NIST Security Category 1: `16`-byte internal tree hashes, `32`-byte public keys, `17,088`-byte signatures, `2^64` signature capacity), verified bit-for-bit against official NIST ACVP KeyGen and deterministic internal SigGen/SigVer KAT vectors. Ledger IDs, note IDs, and transcripts use 256/512-bit FIPS 202 `SHA3`/`SHAKE256`; those wider digest sizes do not apply to `SLH-DSA-SHAKE-128f`'s internal 16-byte tree nodes.
- **Account XMSS Trees (`h = 10`):** Accounts reuse the exact FIPS 205 WOTS+ and XMSS primitives with disk-cached public tree nodes (`.xmsscache`), pre-sign `fsync` of the monotonic leaf counter, and `pending_cell.vcbin` exact-byte retries paired with `DryRunReq`.
- **RFC 8439 Poly1305:** Constant-time 26-bit limb implementation (zero lookup tables, zero secret-dependent branches), verified against RFC 8439 Section 2.5.2 and Appendix A.3 vectors, authenticating fixed-length `seq_le || ciphertext` (248 bytes).

---

## Workspace Crates (`0` external crates)

- `crates/lc-minicrypt` — `Keccak-f[1600]` (`SHA3-256`, `SHA3-512`, `SHAKE256`, FIPS 202 KATs), `EntropySource` trait + fail-closed `OsEntropy` (`/dev/urandom`) + `ShakeRng`, Goldilocks `Fp` / `Fp2` + radix-2 NTT, `SHAKE256` Merkle trees, exact NIST FIPS 205 `SLH-DSA-SHAKE-128f` & XMSS account trees, standalone lab blinded `F_{p^2}` DEEP-FRI STARK.
- `crates/lc-quantum` — Constant-time RFC 8439 Poly1305, single-use `OtpTape`, software quantum-state simulator, `QuantumBellSource` trait, DI-QKD & Wiesner Quantum Money lab modules.
- `crates/lc-spacetime` — BGW / Shamir IT-MPC over `EntropySource` & OTP links, Byzantine liar-detecting reconstruction, proactive share refresh, lab relativistic commitments & decentralized quantum vault simulator.
- `crates/lc-lattice` — `NetworkManifest` (`2q > n`, supply cap, genesis notes), incremental `NoteMerkleTrie`, canonical `CausalCell` (`note_id`, XMSS account auth, personal `BatchInclusionProof`), leaderless `CausalLattice` state machine.
- `crates/lc-wire` — Strict canonical binary codec + 2,000-iteration mutation fuzzer, `DiskOtpPad` (headerless 256B Poly1305 + forward resync), `ValidatorSigner` (`0o600` + `fsync` counter), `ConsensusWal`, `LatticeLog`, multi-threaded two-plane TCP daemon, 5-validator WAL chaos simulator.
- `crates/lc-cli` — `vibecoded-chain` binary (`shell`, `keygen`, `pad forge`, `node`, `ping`, `lab`, `redteam`, `bench`, `all`) + real 2-OS-process integration test.

---

## Verification Suite (Implemented & Covered by Tests)

All **41 workspace unit/integration tests** and **12 adversarial regression checks** run in `--release` with zero external crates:

- **Cryptographic KATs:** NIST FIPS 202 (short + 1M-byte long vectors), NIST ACVP FIPS 205 `SLH-DSA-SHAKE-128f` KeyGen + SigGen/SigVer KATs, RFC 8439 Poly1305 Section 2.5.2 & Appendix A.3 vectors.
- **Consensus & Persistence:** K3 3-simultaneous-restart conflicting-fork safety test, 5-validator in-process WAL chaos simulator (random reordering, packet drops, duplicates, mid-flight restarts, `note_state_root` convergence), heterogeneous multi-cell personal batch quorum & forgery tests, real **2-OS-process** `vibecoded-chain node` finalize/kill/restart + 1-byte corrupt-log fatal-exit test.
- **Ledger & Account Rules:** Unauthorized mint & supply-cap rejection, `note_id` uniqueness, canonical `cell_id` binding, monotonic XMSS leaf enforcement, rejected-cell recovery, reserved-leaf `TreeRollover`, post-reboot Dark-Plane `ColdRootRecovery`.
- **Networking & Dark Plane:** `pool_size + 1` silent-TCP connection non-blocking test, 100-offline-retry Dark Plane test (burns strictly 1 OTP slot), junk-probe backoff & dropped-frame forward-window resync test, 2,000-iteration deterministic codec mutation fuzzer.

---

## Quick Start

```bash
# Build & run all 41 unit, chaos-simulator, fuzzer, and 2-process integration tests
cargo test --workspace --release

# Launch the interactive 5-node local P2P console
cargo run --release

# Run the quarantined lab, 12-check adversarial suite, and benchmarks
cargo run --release -- all
```

### Standalone Multi-Host Validator Commands

```bash
# 1. Generate a persistent 0o600 FIPS 205 validator keypair
vibecoded-chain keygen ./node0

# 2. Forge directed OS-entropy OTP pads (deliver RX pads offline)
vibecoded-chain pad forge p0_tx.vcpad p0_rx.vcpad 256

# 3. Start a manifest-bound validator node (loads manifest.vcman, validator.vcsec, WAL, and log)
vibecoded-chain node ./manifest.vcman 0 0.0.0.0:9101 0.0.0.0:9201 ./node0 p0_tx.vcpad p0_rx.vcpad

# 4. Probe Plane 1 status (consumes 0 OTP bytes)
vibecoded-chain ping <IP>:9101
```

---

## Benchmarks (Single-Core Release, `v0.5`, Zero External Crates)

| Primitive | Measured Performance |
|---|---|
| `SHAKE256` (`Keccak-f[1600]`) | ~133 MB/s |
| Gasless Anti-Spam Stamp (16-bit `SHAKE256`) | ~42.8 ms |
| XMSS Account Tree `h = 10` (cache build / sign / verify) | ~409 ms / 0.21 ms / 0.24 ms |
| NIST FIPS 205 `SLH-DSA-SHAKE-128f` (keygen / sign / verify) | ~3.2 ms / 75.1 ms / 4.46 ms |
| Lab `F_{p^2}` DEEP-FRI STARK (`64` queries, salted leaves: prove / verify / size) | ~325.5 ms / 12.0 ms / 382 KB |
| BGW IT-MPC Multiply (5-node MAC-before-burn) | ~0.027 ms |

---

## Threat-Model Honesty & Current Limitations

This is an experimental, unaudited `v0.5` prototype — **do not store real value on it**:

- **Commodity PC randomness vs. information-theoretic secrecy:** On a standard computer, `OsEntropy` and `.vcpad` forging read `/dev/urandom` (a computational OS CSPRNG). True information-theoretic secrecy for OTP channels and Shamir MPC requires plugging a hardware QRNG or DI-QKD device into the `EntropySource` trait and exchanging pads physically.
- **Hot key & backup custody:** Past burned XMSS leaves are dead and the cold recovery key is Shamir-shattered across Dark-Plane nodes, **but** the active unspent XMSS seed still resides in `operator.vckey` (`0o600`) on disk until spent or rolled over. Restoring `operator.vckey` from a backup risks double-signing a leaf and MUST be followed by `ColdRootRecovery`. Keep `.vcpad` recovery pads on separate media from `operator.vckey` (co-locating them gives an attacker access to both).
- **Dark Plane metadata (not DPI-invisible):** Dark frames have **no plaintext header fields**, but fixed 256-byte TCP packets on a dedicated port remain identifiable to network observers by packet size and timing.
- **Transparent notes:** Ledger notes expose `public_value` on-chain (`note_id` prevents overwrites and double-spends, without hiding amounts). The lab STARK's `final_acc` is a 64-bit Goldilocks field demo accumulator, not a private-note commitment.
- **Fixed validator set & no abort certificate in `v0.5`:** Validator rotation and `QuorumAbortCert` are intentionally deferred beyond `v0.5`. An equivocating wallet that signs two conflicting cells for the same epoch locks only its own continuum.
- **Hardware & platform caveats:** Overwriting `.vcpad` bytes with zeros does not physically erase NAND flash on Copy-on-Write filesystems / SSDs (use `tmpfs` / RAM-disk for hot pads); `/dev/urandom` targets Unix/macOS/Linux; constant-time CPU side-channel testing (`dudect`) and formal external cryptographic audit have not been performed.
- **Quantum & relativistic modules are software labs:** `vibecoded-chain lab` simulates quantum states and relativistic light cones in software and is completely decoupled from ledger consensus.

---

**Follow development:** [@sholi_software](https://t.me/sholi_software)
