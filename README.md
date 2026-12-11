# Vibecoded Chain

> **Early WIP (`v0.4`, experimental & unaudited) — actively expanding.** Just vibecoding a post-quantum chain from scratch with **Google Neon** based on my very specific view of reality. **Telegram: [@sholi_software](https://t.me/sholi_software)**
>
> **Disclaimer:** **No token exists and none has been created — this is just code on GitHub.**

### Why This Exists (In Plain English)

In legacy blockchains, a thief looks for a lockpick to break a mathematical lock (elliptic curves, RSA, browser wallets). Here, **there is nothing to steal and nothing to decrypt** — old signing keys have already self-destructed, any compromised node below quorum holds a useless random shard (**0 bits**), and secret peer channels carry pure random noise.

Instead of ERC-20 tokens stored inside a Solidity table behind an elliptic-curve lock, **Vibecoded Chain uses Post-Quantum Notes** — independent `SHA3-512` bearer "bills" verified directly in the core: when spent, a note's unique nullifier is crossed out forever and a fresh note is issued to the recipient, with zero Solidity and zero elliptic curves.

- **Zero external libraries:** 100% pure Rust standard library — zero supply-chain dependencies.
- **No legacy crypto or browser surface:** zero elliptic curves, RSA, lattices, TLS, HTTP, browser wallets, seed phrases, or gas fees.
- **Self-destructing one-time keys:** every signing key burns after a single action — stealing an old key gives an attacker nothing.
- **Shattered secrets (0 bits below quorum):** sensitive secrets are split across independent nodes over single-use One-Time Pads — compromising nodes below quorum yields strictly **0 bits** even to infinite compute.

---

## Core Architectural Postulates

1. **Zero-Algebra Public Verifiability (Pure Minicrypt)**
   Public integrity relies exclusively on unstructured sponge hashing (`Keccak-f[1600]` / `SHA3-512` / `SHAKE256`, verified against NIST FIPS 202 vectors): move-only one-time `WOTS+` hash-ratchet signatures rotated per causal transition, stateless `SPHINCS+` roots, and a from-scratch blinded `F_{p^2}` DEEP-FRI ZK-STARK backed strictly by `SHAKE256` Merkle commitments.
2. **Information-Theoretic Secrecy & Non-Clonability**
   Secret traffic travels over a physically isolated dark wire plane using fixed 256-byte headerless packets protected by raw OS-entropy One-Time Pads (`.vcpad`) and single-use Carter-Wegman universal MACs over `F_{2^127 - 1}` with **MAC-before-burn** verification (forged packets burn `0` bytes). Quantum primitives (DI-QKD CHSH Bell verification and Wiesner unclonable notes) live behind a hardware trait (`QuantumBellSource`) and an explicitly quarantined physics simulator (`lab`).
3. **Spacetime & Multi-Party Unconditionality**
   Private custody runs on `(t, n)` Shamir / BGW Information-Theoretic MPC over OTP links (`0` bits leaked to any `<= t` coalition regardless of adversary compute), upgraded with Byzantine liar detection during reconstruction and proactive share refreshing.
4. **Minimal Attack Surface**
   Zero third-party Cargo crates (`Cargo.toml` contains only workspace crates), zero embedded HTTP servers, zero browser/JS UIs, and zero static `SPHINCS+` secret keys on hot disk (cold roots are Shamir-shattered into IT-MPC shares and wiped immediately after Continuum genesis).

---

## Two-Plane Architecture

| Plane | Purpose | Wire & Consensus Mechanics |
|---|---|---|
| **Plane 1 — Public Minicrypt P2P Mesh** *(0 bytes OTP)* | Blind `SHA3-512` sealing (`BlindSeal`, no filenames/plaintext), post-quantum **Note Commitments & Nullifiers** (`NoteMint`/`NoteTransfer`), and **True-ZK `F_{p^2}` STARK** transitions | Self-authenticating binary TCP, single-entry autonomous P2P gossip, **Leaderless Two-Phase 4/5 `QuorumCert` Finality** with `(continuum_id, epoch)` & `nullifier` equivocation locks, gasless 12-bit `SHAKE256` anti-spam stamp, trustless `QuorumCert` catch-up sync |
| **Plane 2 — Dark 256B OTP Plane** | 5-node IT-MPC secret custody, cold `SPHINCS+` root sharding, encrypted dead-drops | Fixed 256-byte headerless buckets (no plaintext magic/size fingerprint), direction-tagged `.vcpad` files from fail-closed OS CSPRNG, MAC-before-burn (circuit-breaker after 8 probes), strict per-party share isolation |
| **Quarantined `lab`** | Executable physics simulation & hardware adapter verification | 2-qubit density-matrix DI-QKD (CHSH Bell gate + ABGMPS Holevo bound + Cascade EC + Toeplitz PA), Wiesner Quantum Money + Bužek-Hillery 1→2 cloner, Relativistic commitments (`|dt| < d/c`) |

---

## Workspace Crates (`0` external crates)

- `crates/lc-minicrypt` — `Keccak-f[1600]` (`SHA3-256`, `SHA3-512`, `SHAKE256`), fail-closed OS entropy, Goldilocks `Fp` & quadratic extension `Fp2 = Fp[u]/(u^2 - 7)` + radix-2 NTT, `SHAKE256` Merkle trees, affine move-only `WOTS+`, stateless `SPHINCS+` (canonical parameter allowlist), blinded `F_{p^2}` DEEP-FRI ZK-STARK.
- `crates/lc-quantum` — 1-qubit pure-state & 2-qubit density-matrix engine, `QuantumBellSource` trait, DI-QKD CHSH pipeline, MAC-before-burn `OtpTape` + Carter-Wegman MAC over `F_{2^127 - 1}`, non-`Clone` Wiesner `QuantumNote` + Bužek-Hillery cloner.
- `crates/lc-spacetime` — BGW IT-MPC over OTP mesh, Byzantine liar-detecting reconstruction, proactive share refresh, relativistic spacetime geometry & commitments, bank-less `DecentralizedQuantumVault`.
- `crates/lc-lattice` — 4D causal cell model, `HashRatchetContinuum` (hot-disk cold-root stripping), `NoteCommitment` + `Nullifier` state, leaderless two-phase `QuorumCert` consensus.
- `crates/lc-wire` — Bounded pure-binary codec, `.vcpad`/`.vckey`/`.vclog` persistence, autonomous two-plane P2P TCP gossip daemon & catch-up sync.
- `crates/lc-cli` — `vibecoded-chain` binary: 5-node local P2P console, standalone `node`/`ping`/`pad forge`, quarantined `lab`, 12-attack `redteam` suite, and `bench`.

---

## Quick Start

```bash
# Build & run all 22 unit and live multi-node P2P integration tests
cargo test --workspace --release

# Launch the interactive 5-node two-plane P2P console
cargo run --release

# Run the quarantined physics lab, 12-attack Red-Team suite, and benchmarks
cargo run --release -- all
```

### Standalone Two-Plane Node Commands

```bash
# 1. Forge raw OS-entropy directed OTP pads (exchange RX offline via USB/airgap)
vibecoded-chain pad forge c2s_tx.vcpad c2s_rx.vcpad 256
vibecoded-chain pad forge s2c_tx.vcpad s2c_rx.vcpad 256

# 2. Start a two-plane node (Plane 1 Public P2P :9101, Plane 2 Dark 256B OTP :9201)
vibecoded-chain node 0.0.0.0:9101 0.0.0.0:9201 ./node-a s2c_tx.vcpad c2s_rx.vcpad 1 <PEER_IP>:9101

# 3. Ping Plane 1 (consumes 0 OTP bytes)
vibecoded-chain ping <IP>:9101
```

---

## Benchmarks (Single-Core Release, Zero External Crates)

| Primitive | Measured Performance |
|---|---|
| `SHAKE256` (`Keccak-f[1600]`) | ~160 MB/s |
| Gasless Anti-Spam Stamp (12-bit `SHAKE256`) | ~0.90 ms |
| `WOTS+` Ratchet (gen+sign / verify) | ~0.97 ms / 0.59 ms |
| `SPHINCS+` (`2^16` leaves, sign / verify) | ~58.6 ms / 1.58 ms |
| Blinded `F_{p^2}` DEEP-FRI ZK-STARK (prove / verify) | ~48.5 ms / 4.43 ms |
| BGW IT-MPC Multiply (5-node MAC-before-burn OTP) | ~0.025 ms |

---

## Threat-Model Honesty & Current Limitations

This is an early, experimental, unaudited `v0.4` research prototype — **do not store high-value production funds on it yet**:
- **No external cryptographic audit or constant-time CPU side-channel hardening** (`dudect` verification pending).
- **Copy-on-Write / SSD flash retention:** overwriting `.vcpad` bytes with `0x00` does not physically erase NAND flash blocks on APFS/NVMe SSDs; mount hot pads on volatile `tmpfs` / RAM-disk for physical erasure.
- **Quantum primitives are simulated in software** (`vibecoded-chain lab`) behind a `QuantumBellSource` hardware trait; classical RAM cannot physically enforce quantum no-cloning.
- **Multi-host consensus config & discovery:** full 5-node `4/5 QuorumCert` P2P gossip runs in the built-in cluster and integration tests; standalone `node` CLI currently initializes a single-sector local quorum and requires manual peer IPs until shared validator manifests and peer discovery are added.
- **OS CSPRNG:** currently uses fail-closed `/dev/urandom` (Unix/macOS/Linux; Windows `BCryptGenRandom` support pending).

---

**Follow development:** [@sholi_software](https://t.me/sholi_software)
