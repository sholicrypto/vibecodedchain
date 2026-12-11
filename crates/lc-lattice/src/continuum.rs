//! XMSS-Tree Account Continuum (`v0.5`) — FIPS 205 WOTS+/XMSS + Cold `SLH-DSA-SHAKE-128f` Root.
//!
//! Design (per Milestone 2 / K4 / P4):
//! - Reuses exact FIPS 205 WOTS+ & XMSS primitives (`lc_minicrypt::slh_dsa`).
//! - Account holds a tree of `2^h` one-time WOTS+ leaves (`h = 10` -> 1,024 leaves default;
//!   `h = 5..=12` allowed). Public tree nodes are cached on disk (`operator.xmsscache`) so signing
//!   is O(h) (< 0.5 ms) instead of recomputing 1,024 WOTS+ keys.
//! - Monotonic `next_leaf_idx` is reserved & fsynced to disk BEFORE computing any signature.
//! - The last 8 leaves (`ACCOUNT_ROLLOVER_RESERVE`) are strictly reserved for planned `TreeRollover`,
//!   so routine root rotation never requires reassembling the cold `SLH-DSA-SHAKE-128f` key.
//! - Cold `SLH-DSA-SHAKE-128f` root is shattered into Dark OTP IT-MPC shares and zeroized after
//!   Genesis; only reassembled offline for emergency `ColdRootRecovery` (e.g., backup restore or
//!   compromise).

use lc_minicrypt::entropy::{ShakeRng, zeroize_bytes};
use lc_minicrypt::field::Fp;
use lc_minicrypt::keccak::{Hash256, Hash512, sha3_256};
use lc_minicrypt::slh_dsa::{
    ACCOUNT_ROLLOVER_RESERVE, ACCOUNT_XMSS_DEFAULT_HEIGHT, N, SlhPublicKey, SlhSecretKey,
    SlhSignature, XmssAccountRoot, XmssAccountSig, xmss_account_build_cache,
    xmss_account_sign_with_cache,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    NormalLeavesExhaustedNeedRollover,
    RolloverLeavesExhaustedNeedColdRecovery,
    InvalidTreeHeight(u8),
    ColdKeyAlreadyWiped,
}

/// XMSS-tree-backed Continuum identity with cold FIPS 205 `SLH-DSA-SHAKE-128f` root.
pub struct HashRatchetContinuum {
    pub label: String,
    pub continuum_id: Hash512,
    cold_pk: SlhPublicKey,
    /// Domain-separated SHA3-256 commitment to `cold_sk.sk_prf` so `ColdRootRecovery` authenticates
    /// ALL 8 Shamir chunks (`sk_seed` via `cold_pk` + `sk_prf` via `cold_prf_hash`) against 2/5 collusion!
    cold_prf_hash: [u8; 32],
    /// Present ONLY during initial Genesis ceremony (or temporary emergency recovery), then wiped.
    cold_sk: Option<SlhSecretKey>,
    pub epoch: u64,
    pub tree_epoch: u64,
    pub active_root: XmssAccountRoot,
    active_sk_seed: [u8; N],
    /// Monotonic counter of the NEXT normal leaf index (`0 .. 2^h - 8`).
    pub next_leaf_idx: u32,
    /// Independent monotonic counter of the NEXT rollover leaf (`2^h - 8 .. 2^h`).
    /// Kept separate from `next_leaf_idx` so a rejected rollover NEVER burns normal leaves!
    pub next_rollover_leaf_idx: u32,
    /// Public 1-indexed binary heap of XMSS tree nodes (`len = 2^(height+1)`).
    pub tree_cache: Vec<[u8; N]>,
}

impl Drop for HashRatchetContinuum {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.active_sk_seed);
    }
}

/// Pending next XMSS tree prepared for a planned `TreeRollover`.
pub struct PreparedRolloverTree {
    pub new_tree_epoch: u64,
    pub new_root: XmssAccountRoot,
    pub new_sk_seed: [u8; N],
    pub new_cache: Vec<[u8; N]>,
}

impl Drop for PreparedRolloverTree {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.new_sk_seed);
    }
}

impl HashRatchetContinuum {
    pub fn derive_continuum_id(cold_pk: &SlhPublicKey) -> Hash512 {
        Hash512::domain(b"VC-CONTINUUM-ID-V5", &[&cold_pk.pk_seed, &cold_pk.pk_root])
    }

    pub fn compute_cold_prf_hash(sk_prf: &[u8; N]) -> [u8; 32] {
        let mut buf = [0u8; 14 + N];
        buf[0..14].copy_from_slice(b"VC-COLD-PRF-V5");
        buf[14..].copy_from_slice(sk_prf);
        let h = sha3_256(&buf);
        zeroize_bytes(&mut buf);
        h
    }

    /// Creates a brand-new Continuum with default height `h = 10` (1,024 leaves).
    pub fn create(label: impl Into<String>, rng: &mut ShakeRng) -> Self {
        Self::create_with_height(label, ACCOUNT_XMSS_DEFAULT_HEIGHT, rng)
    }

    /// Creates a Continuum with explicit XMSS height `h` (`5..=12`).
    pub fn create_with_height(
        label: impl Into<String>,
        height: u8,
        rng: &mut ShakeRng,
    ) -> Self {
        assert!(XmssAccountRoot::is_valid_height(height));
        let cold_sk = SlhSecretKey::generate(rng);
        let cold_pk = cold_sk.public_key();
        let (mut s_sk, mut s_prf, _) = cold_sk.export_seeds();
        let cold_prf_hash = Self::compute_cold_prf_hash(&s_prf);
        zeroize_bytes(&mut s_sk);
        zeroize_bytes(&mut s_prf);
        let continuum_id = Self::derive_continuum_id(&cold_pk);

        let active_sk_seed = rng.random_array::<N>();
        let active_pk_seed = rng.random_array::<N>();
        let tree_cache = xmss_account_build_cache(&active_sk_seed, &active_pk_seed, 0, height);
        let active_root = XmssAccountRoot {
            pk_seed: active_pk_seed,
            root: tree_cache[1],
            height,
        };
        let next_rollover_leaf_idx = active_root
            .leaf_count()
            .saturating_sub(ACCOUNT_ROLLOVER_RESERVE);

        Self {
            label: label.into(),
            continuum_id,
            cold_pk,
            cold_prf_hash,
            cold_sk: Some(cold_sk),
            epoch: 0,
            tree_epoch: 0,
            active_root,
            active_sk_seed,
            next_leaf_idx: 0,
            next_rollover_leaf_idx,
            tree_cache,
        }
    }

    pub fn cold_pk(&self) -> SlhPublicKey {
        self.cold_pk
    }

    pub fn cold_prf_hash(&self) -> [u8; 32] {
        self.cold_prf_hash
    }

    pub fn has_hot_cold_root(&self) -> bool {
        self.cold_sk.is_some()
    }

    pub fn remaining_normal_leaves(&self) -> u32 {
        let limit = self
            .active_root
            .leaf_count()
            .saturating_sub(ACCOUNT_ROLLOVER_RESERVE);
        limit.saturating_sub(self.next_leaf_idx)
    }

    /// Signs a cold-root authorization (Genesis or Recovery) with FIPS 205 `SLH-DSA-SHAKE-128f`.
    pub fn sign_cold_root(&self, msg: &[u8], rng: &mut ShakeRng) -> SlhSignature {
        let sk = self
            .cold_sk
            .as_ref()
            .expect("cold SLH-DSA root has already been shattered/wiped from hot memory");
        let addrnd = rng.random_array::<N>();
        sk.sign_pure(msg, b"VC-COLD-V5", Some(addrnd))
    }

    /// Exports cold SLH-DSA secret seeds as 8 `Fp` chunks (`sk_seed(16B) || sk_prf(16B)`) for
    /// Shamir IT-MPC sharding, then IMMEDIATELY drops & zeroizes `self.cold_sk`!
    pub fn extract_cold_root_chunks_and_wipe(&mut self) -> Option<Vec<Fp>> {
        let sk = self.cold_sk.take()?;
        let (mut s_sk, mut s_prf, _) = sk.export_seeds();
        let mut chunks = Vec::with_capacity(8);
        for c in s_sk.chunks_exact(4).chain(s_prf.chunks_exact(4)) {
            let v = u32::from_le_bytes(c.try_into().unwrap()) as u64;
            chunks.push(Fp::new(v));
        }
        zeroize_bytes(&mut s_sk);
        zeroize_bytes(&mut s_prf);
        drop(sk);
        Some(chunks)
    }

    /// Reconstructs a temporary cold `SlhSecretKey` from the 8 IT-MPC `Fp` chunks + public `pk_seed`.
    pub fn reconstruct_cold_sk_from_chunks(
        chunks: &[Fp],
        pk_seed: [u8; N],
    ) -> Result<SlhSecretKey, &'static str> {
        if chunks.len() != 8 {
            return Err("expected 8 cold-root Fp chunks");
        }
        let mut raw = [0u8; 32];
        for (i, ch) in chunks.iter().enumerate() {
            let v = ch.as_u64();
            if v > u32::MAX as u64 {
                return Err("corrupt cold-root chunk exceeds u32");
            }
            raw[i * 4..(i + 1) * 4].copy_from_slice(&(v as u32).to_le_bytes());
        }
        let mut sk_seed: [u8; N] = raw[0..16].try_into().unwrap();
        let mut sk_prf: [u8; N] = raw[16..32].try_into().unwrap();
        zeroize_bytes(&mut raw);
        let sk = SlhSecretKey::from_seeds(sk_seed, sk_prf, pk_seed);
        zeroize_bytes(&mut sk_seed);
        zeroize_bytes(&mut sk_prf);
        Ok(sk)
    }

    /// Reconstructs and cryptographically verifies the recovered cold `SlhSecretKey` against
    /// `expected_cold_pk` (and optionally `expected_prf_hash` covering `sk_prf` too!).
    pub fn reconstruct_cold_sk_verified(
        chunks: &[Fp],
        expected_cold_pk: &SlhPublicKey,
    ) -> Result<SlhSecretKey, &'static str> {
        Self::reconstruct_cold_sk_verified_full(chunks, expected_cold_pk, None)
    }

    pub fn reconstruct_cold_sk_verified_full(
        chunks: &[Fp],
        expected_cold_pk: &SlhPublicKey,
        expected_prf_hash: Option<&[u8; 32]>,
    ) -> Result<SlhSecretKey, &'static str> {
        let sk = Self::reconstruct_cold_sk_from_chunks(chunks, expected_cold_pk.pk_seed)?;
        if sk.public_key() != *expected_cold_pk {
            return Err(
                "reconstructed cold SLH-DSA key does not match expected cold_pk (Byzantine collusion?)",
            );
        }
        if let Some(exp_prf) = expected_prf_hash {
            let (mut s_sk, mut s_prf, _) = sk.export_seeds();
            let got = Self::compute_cold_prf_hash(&s_prf);
            zeroize_bytes(&mut s_sk);
            zeroize_bytes(&mut s_prf);
            if got != *exp_prf {
                return Err(
                    "reconstructed cold SLH-DSA sk_prf hash mismatch (Byzantine collusion on sk_prf chunks!)",
                );
            }
        }
        Ok(sk)
    }

    /// Reconstructs a hot account capsule from disk (plus optional pre-loaded public tree cache).
    #[allow(clippy::too_many_arguments)]
    pub fn from_hot_persisted(
        label: String,
        cold_pk: SlhPublicKey,
        cold_prf_hash: [u8; 32],
        epoch: u64,
        tree_epoch: u64,
        active_root: XmssAccountRoot,
        active_sk_seed: [u8; N],
        next_leaf_idx: u32,
        next_rollover_leaf_idx: u32,
        cached_nodes: Option<Vec<[u8; N]>>,
    ) -> Self {
        assert!(
            XmssAccountRoot::is_valid_height(active_root.height),
            "invalid XMSS account tree height {}",
            active_root.height
        );
        let continuum_id = Self::derive_continuum_id(&cold_pk);
        let expected_len = 2usize << active_root.height;
        let tree_cache = match cached_nodes {
            Some(c) if c.len() == expected_len && c[1] == active_root.root => c,
            _ => xmss_account_build_cache(
                &active_sk_seed,
                &active_root.pk_seed,
                tree_epoch,
                active_root.height,
            ),
        };
        Self {
            label,
            continuum_id,
            cold_pk,
            cold_prf_hash,
            cold_sk: None,
            epoch,
            tree_epoch,
            active_root,
            active_sk_seed,
            next_leaf_idx,
            next_rollover_leaf_idx,
            tree_cache,
        }
    }

    /// Exports hot capsule fields (ZERO cold SLH-DSA secret bytes).
    #[allow(clippy::type_complexity)]
    pub fn export_hot_persisted(
        &self,
    ) -> (
        String,
        SlhPublicKey,
        [u8; 32],
        u64,
        u64,
        XmssAccountRoot,
        [u8; N],
        u32,
        u32,
    ) {
        (
            self.label.clone(),
            self.cold_pk,
            self.cold_prf_hash,
            self.epoch,
            self.tree_epoch,
            self.active_root,
            self.active_sk_seed,
            self.next_leaf_idx,
            self.next_rollover_leaf_idx,
        )
    }

    /// Reserves the next leaf index for a normal cell (`leaf_idx < 2^h - 8`).
    /// CALLER MUST persist & fsync the updated `next_leaf_idx` to disk BEFORE calling `sign_leaf`!
    pub fn reserve_normal_leaf(&mut self) -> Result<u32, AccountError> {
        let limit = self
            .active_root
            .leaf_count()
            .saturating_sub(ACCOUNT_ROLLOVER_RESERVE);
        if self.next_leaf_idx >= limit {
            return Err(AccountError::NormalLeavesExhaustedNeedRollover);
        }
        let leaf = self.next_leaf_idx;
        self.next_leaf_idx += 1;
        Ok(leaf)
    }

    /// Reserves one of the last 8 leaves (`[2^h - 8 .. 2^h)`) for a planned `TreeRollover`.
    /// Uses an independent counter so a rejected rollover NEVER burns normal leaves (`0..2^h - 8`)!
    /// CALLER MUST persist & fsync `next_rollover_leaf_idx` to disk BEFORE signing!
    pub fn reserve_rollover_leaf(&mut self) -> Result<u32, AccountError> {
        let total = self.active_root.leaf_count();
        let start = total.saturating_sub(ACCOUNT_ROLLOVER_RESERVE);
        let leaf = self.next_rollover_leaf_idx.max(start);
        if leaf >= total {
            return Err(AccountError::RolloverLeavesExhaustedNeedColdRecovery);
        }
        self.next_rollover_leaf_idx = leaf + 1;
        Ok(leaf)
    }

    /// Prepares a fresh next XMSS tree for `TreeRollover` or `ColdRootRecovery` at `self.tree_epoch + 1`.
    pub fn prepare_next_tree(
        &self,
        new_height: u8,
        rng: &mut ShakeRng,
    ) -> Result<PreparedRolloverTree, AccountError> {
        self.prepare_tree_for_epoch(self.tree_epoch + 1, new_height, rng)
    }

    /// Prepares a fresh XMSS tree for an explicit on-chain `target_tree_epoch` (needed for
    /// `W1` `ColdRootRecovery` after restoring a stale wallet backup from an older `tree_epoch`!).
    pub fn prepare_tree_for_epoch(
        &self,
        target_tree_epoch: u64,
        new_height: u8,
        rng: &mut ShakeRng,
    ) -> Result<PreparedRolloverTree, AccountError> {
        if !XmssAccountRoot::is_valid_height(new_height) {
            return Err(AccountError::InvalidTreeHeight(new_height));
        }
        let new_sk_seed = rng.random_array::<N>();
        let new_pk_seed = rng.random_array::<N>();
        let new_cache =
            xmss_account_build_cache(&new_sk_seed, &new_pk_seed, target_tree_epoch, new_height);
        let new_root = XmssAccountRoot {
            pk_seed: new_pk_seed,
            root: new_cache[1],
            height: new_height,
        };
        Ok(PreparedRolloverTree {
            new_tree_epoch: target_tree_epoch,
            new_root,
            new_sk_seed,
            new_cache,
        })
    }

    /// Signs a 32-byte canonical signing digest using an ALREADY-RESERVED `leaf_idx` on the active tree.
    pub fn sign_reserved_leaf(&self, leaf_idx: u32, signing_digest: &Hash256) -> XmssAccountSig {
        xmss_account_sign_with_cache(
            &self.active_sk_seed,
            &self.active_root.pk_seed,
            self.tree_epoch,
            self.active_root.height,
            leaf_idx,
            &signing_digest.0,
            &self.tree_cache,
        )
    }

    /// Signs leaf `0` of a prepared next tree (used for `ColdRootRecovery`).
    pub fn sign_recovery_leaf0(
        prepared: &PreparedRolloverTree,
        signing_digest: &Hash256,
    ) -> XmssAccountSig {
        xmss_account_sign_with_cache(
            &prepared.new_sk_seed,
            &prepared.new_root.pk_seed,
            prepared.new_tree_epoch,
            prepared.new_root.height,
            0,
            &signing_digest.0,
            &prepared.new_cache,
        )
    }

    /// Activates a prepared rollover/recovery tree locally AFTER the cell finalizes (`W2`-idempotent!).
    /// `initial_next_leaf` is `0` for `TreeRollover` and `1` for `ColdRootRecovery` (leaf 0 signed recovery).
    pub fn install_new_tree(&mut self, prepared: PreparedRolloverTree, initial_next_leaf: u32) {
        let next_epoch = self.epoch + 1;
        self.install_new_tree_at_epoch(prepared, initial_next_leaf, next_epoch);
    }

    /// Idempotent tree installation with an explicit post-finality `post_epoch` (`W1` / `W2`).
    /// If `self.tree_epoch >= prepared.new_tree_epoch`, does nothing (prevents double-counting `epoch`!).
    pub fn install_new_tree_at_epoch(
        &mut self,
        prepared: PreparedRolloverTree,
        initial_next_leaf: u32,
        post_epoch: u64,
    ) {
        if self.tree_epoch >= prepared.new_tree_epoch {
            return;
        }
        zeroize_bytes(&mut self.active_sk_seed);
        self.tree_epoch = prepared.new_tree_epoch;
        self.active_root = prepared.new_root;
        self.active_sk_seed = prepared.new_sk_seed;
        self.tree_cache = prepared.new_cache.clone();
        self.next_leaf_idx = initial_next_leaf;
        self.next_rollover_leaf_idx = self
            .active_root
            .leaf_count()
            .saturating_sub(ACCOUNT_ROLLOVER_RESERVE);
        self.epoch = self.epoch.max(post_epoch);
    }

    /// Advances `epoch` locally after a normal cell finalizes.
    pub fn mark_epoch_finalized(&mut self) {
        self.epoch += 1;
    }
}
