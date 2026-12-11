//! Hash-Ratchet Identity Continuum — ZERO static addresses, ZERO BIP-39 seed phrases, ZERO hot SPHINCS+ keys!
//!
//! v0.3 Security Hardening:
//! - `sphincs_sk` is `Option<SphincsSecretKey>`: after signing Genesis, callers call
//!   `shatter_cold_root_and_wipe` to split the cold SPHINCS+ root into `(t, n)` Shamir IT-MPC
//!   recovery shares and IMMEDIATELY DROP & ZEROIZE `sphincs_sk`!
//! - Hot disk capsules (`operator.vckey`) store ONLY the public `sphincs_pk` + the single
//!   current unburned ephemeral `WotsOneTimeKey` — ZERO static reusable private keys on hot disk!

use lc_minicrypt::entropy::{ShakeRng, zeroize_bytes};
use lc_minicrypt::field::Fp;
use lc_minicrypt::keccak::{Hash256, Hash512};
use lc_minicrypt::sphincs::{SphincsParams, SphincsPublicKey, SphincsSecretKey, SphincsSignature};
use lc_minicrypt::wots::{WotsAddress, WotsOneTimeKey, WotsPublicKey, WotsSignature};

/// Mutable Hash-Ratchet Identity (no static address, no algebraic keys, no hot cold-root).
pub struct HashRatchetContinuum {
    pub label: String,
    pub continuum_id: Hash512,
    sphincs_pk: SphincsPublicKey,
    /// Present ONLY during initial Genesis ceremony (or temporary offline recovery), then wiped!
    sphincs_sk: Option<SphincsSecretKey>,
    pub epoch: u64,
    active_wots: Option<WotsOneTimeKey>,
    pub active_wots_pk: WotsPublicKey,
}

impl HashRatchetContinuum {
    /// Creates a brand-new Continuum anchored by a fresh stateless SPHINCS+ root + epoch-0 WOTS+ key.
    pub fn create(label: impl Into<String>, rng: &mut ShakeRng) -> Self {
        let sphincs_sk = SphincsSecretKey::generate(rng, SphincsParams::LIGHTCONE_FAST);
        let spk = sphincs_sk.public_key();
        let continuum_id = Hash512::domain(
            b"VIBECODED-CONTINUUM-ID",
            &[&spk.pk_seed, &spk.root.0],
        );
        let init_wots = WotsOneTimeKey::generate(
            rng,
            WotsAddress {
                layer: 0,
                tree: 0,
                keypair: 0,
            },
        );
        let active_wots_pk = init_wots.public_key();

        Self {
            label: label.into(),
            continuum_id,
            sphincs_pk: spk,
            sphincs_sk: Some(sphincs_sk),
            epoch: 0,
            active_wots: Some(init_wots),
            active_wots_pk,
        }
    }

    pub fn sphincs_pk(&self) -> SphincsPublicKey {
        self.sphincs_pk
    }

    pub fn has_hot_cold_root(&self) -> bool {
        self.sphincs_sk.is_some()
    }

    /// Signs a cold-root authorization (Genesis or Recovery) with stateless SPHINCS+.
    pub fn sign_cold_root(&self, msg: &[u8], rng: &mut ShakeRng) -> SphincsSignature {
        self.sphincs_sk
            .as_ref()
            .expect("cold SPHINCS+ root has already been shattered/wiped from hot memory!")
            .sign(msg, rng)
    }

    /// Exports raw cold-root secret chunks (16 x u32 -> Fp) for offline IT-MPC Shamir sharding,
    /// then IMMEDIATELY DROPS & VOLATILE-ZEROIZES `self.sphincs_sk` from hot memory!
    /// Enforces security invariant: ZERO static reusable private keys on hot disk!
    pub fn extract_cold_root_chunks_and_wipe(&mut self) -> Option<Vec<Fp>> {
        let sk = self.sphincs_sk.take()?;
        let (mut s_sk, mut s_prf, _) = sk.export_seeds();
        let mut chunks = Vec::with_capacity(16);
        for c in s_sk.chunks_exact(4).chain(s_prf.chunks_exact(4)) {
            let v = u32::from_le_bytes(c.try_into().unwrap()) as u64;
            chunks.push(Fp::new(v));
        }
        zeroize_bytes(&mut s_sk);
        zeroize_bytes(&mut s_prf);
        drop(sk); // volatile zeroization in SphincsSecretKey::drop!
        Some(chunks)
    }

    /// Reconstructs a HOT Continuum capsule from disk — contains ZERO `sphincs_sk` secret bytes!
    pub fn from_hot_persisted(
        label: String,
        sphincs_pk: SphincsPublicKey,
        epoch: u64,
        wots_sk_seed: [u8; 32],
        wots_pk_seed: [u8; 32],
        wots_addr: WotsAddress,
    ) -> Self {
        let continuum_id = Hash512::domain(
            b"VIBECODED-CONTINUUM-ID",
            &[&sphincs_pk.pk_seed, &sphincs_pk.root.0],
        );
        let wots = WotsOneTimeKey::from_seeds(wots_sk_seed, wots_pk_seed, wots_addr);
        let active_wots_pk = wots.public_key();
        Self {
            label,
            continuum_id,
            sphincs_pk,
            sphincs_sk: None,
            epoch,
            active_wots: Some(wots),
            active_wots_pk,
        }
    }

    /// Exports ONLY hot public root + current unburned ephemeral WOTS+ state (0 static secret keys!).
    pub fn export_hot_persisted(
        &self,
    ) -> (String, SphincsPublicKey, u64, [u8; 32], [u8; 32], WotsAddress) {
        let (w_sk, w_pk, w_addr) = self
            .active_wots
            .as_ref()
            .expect("active WOTS key missing")
            .export_seeds();
        (
            self.label.clone(),
            self.sphincs_pk,
            self.epoch,
            w_sk,
            w_pk,
            w_addr,
        )
    }

    /// Prepares the NEXT ephemeral WOTS+ key, signs `cell_digest` by **permanently consuming**
    /// the current WOTS+ key, and advances the ratchet epoch!
    pub fn ratchet_sign_once<F>(
        &mut self,
        rng: &mut ShakeRng,
        build_digest: F,
    ) -> (u64, WotsPublicKey, WotsPublicKey, WotsSignature)
    where
        F: FnOnce(u64, WotsPublicKey, WotsPublicKey) -> Hash256,
    {
        let current_epoch = self.epoch;
        let current_key = self
            .active_wots
            .take()
            .expect("ratchet key already consumed");
        let current_pk = current_key.public_key();

        let next_key = WotsOneTimeKey::generate(
            rng,
            WotsAddress {
                layer: 0,
                tree: current_epoch + 1,
                keypair: 0,
            },
        );
        let next_pk = next_key.public_key();

        let digest = build_digest(current_epoch, current_pk, next_pk);
        let sig = current_key.sign_once(&digest.0);

        self.epoch = current_epoch + 1;
        self.active_wots_pk = next_pk;
        self.active_wots = Some(next_key);

        (current_epoch, current_pk, next_pk, sig)
    }
}
