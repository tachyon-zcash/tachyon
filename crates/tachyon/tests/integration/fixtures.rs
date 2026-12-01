extern crate alloc;

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use core::ops::Deref;
use std::{sync::Mutex, thread};

use ragu::{WalletRank, pasta::Pasta};
use rand::{SeedableRng as _, rngs::StdRng};
use zcash_tachyon::{
    bundle::Bundle,
    stamp::{self, StampState, proof::App},
};

pub mod pool;
pub mod qr;
pub mod wallet;

static APPLICATIONS: ApplicationPool<App<'static>> = ApplicationPool::new();

/// Applications of one profile that are not currently leased.
struct ApplicationPool<A>(Mutex<Vec<Box<A>>>);

impl<A> ApplicationPool<A> {
    const fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    fn lease(&'static self, build: impl FnOnce() -> Box<A>) -> ApplicationLease<A> {
        let application = self.0.lock().unwrap().pop();
        ApplicationLease {
            application: Some(application.unwrap_or_else(build)),
            pool: self,
        }
    }
}

/// An application borrowed from the pool until it is dropped.
/// A test that panics mid-proof may leave its application in a state the next
/// test should not inherit.
pub struct ApplicationLease<A: 'static> {
    application: Option<Box<A>>,
    pool: &'static ApplicationPool<A>,
}

impl<A> Deref for ApplicationLease<A> {
    type Target = A;

    fn deref(&self) -> &Self::Target {
        self.application.as_deref().unwrap()
    }
}

impl<A> Drop for ApplicationLease<A> {
    fn drop(&mut self) {
        if !thread::panicking() {
            self.pool
                .0
                .lock()
                .unwrap()
                .push(self.application.take().unwrap());
        }
    }
}

pub fn application() -> ApplicationLease<App<'static>> {
    APPLICATIONS.lease(|| stamp::proof::new_application::<Pasta, WalletRank>(()).unwrap())
}

pub(crate) fn keyed_rng(name: &str, key: &[u8]) -> StdRng {
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"Tachyon-FixtRng")
        .to_state()
        .update(name.as_bytes())
        .update(&[0])
        .update(key)
        .finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(digest.as_bytes());
    StdRng::from_seed(seed)
}

/// Values that their key determines, each proved once for the process.
pub(crate) struct Proved<V> {
    name: &'static str,
    slots: Mutex<BTreeMap<Vec<u8>, Arc<Mutex<Option<V>>>>>,
}

impl<V: Clone> Proved<V> {
    pub(crate) const fn new(name: &'static str) -> Self {
        Self {
            name,
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    /// The value under `key`. The first caller proves it, with an rng seeded
    /// from this fixture's name and the key. A caller that asks while it is
    /// being proved waits. If proving panicked, every later caller panics too.
    pub(crate) fn get(&self, key: &[u8], prove: impl FnOnce(&mut StdRng) -> V) -> V {
        let slot = {
            let mut slots = self.slots.lock().unwrap();
            Arc::clone(slots.entry(key.to_vec()).or_default())
        };
        let name = self.name;
        let mut stored = slot
            .lock()
            .unwrap_or_else(|_| panic!("{name} failed to prove"));
        if stored.is_none() {
            *stored = Some(prove(&mut keyed_rng(name, key)));
        }
        stored.as_ref().unwrap().clone()
    }
}

pub fn mock_sighash(bundle_digest: [u8; 32]) -> [u8; 32] {
    let hash = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"pretend sighash")
        .to_state()
        .update(&bundle_digest)
        .finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_bytes());
    out
}

pub fn mock_txid<S: StampState + 'static>(bundle: &Bundle<S>) -> [u8; 32] {
    let hash = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"pretend txid")
        .to_state()
        .update(&bundle.commitment())
        .finalize();
    let mut txid = [0u8; 32];
    txid.copy_from_slice(hash.as_bytes());
    txid
}
