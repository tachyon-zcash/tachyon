extern crate alloc;

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use core::ops::Deref;
use std::{
    sync::{Condvar, Mutex},
    thread,
};

use ragu::{WalletRank, pasta::Pasta};
use rand::{SeedableRng as _, rngs::StdRng};
use zcash_tachyon::{
    bundle::Bundle,
    stamp::{self, StampState, proof::App},
};

pub mod aggregator;
pub mod pool;
pub mod qr;
pub mod wallet;

/// The fields before the adjunct list or frame in a stamp trailer.
pub(crate) fn trailer_prefix<P: stamp::Proof, A>(stamp: &stamp::Stamp<P, A>) -> Vec<u8> {
    let mut bytes = Vec::new();
    stamp.anchor.write(&mut bytes).unwrap();
    stamp.tachygram_set.write(&mut bytes).unwrap();
    bytes
}

static APPLICATIONS: ApplicationPool<App<'static>> = ApplicationPool::new(2);

/// Applications of one profile, built on demand up to a fixed limit.
struct ApplicationPool<A> {
    limit: usize,
    state: Mutex<ApplicationPoolState<A>>,
    available: Condvar,
}

struct ApplicationPoolState<A> {
    idle: Vec<Box<A>>,
    // Includes idle and leased applications, as well as builds in progress.
    live: usize,
}

impl<A: 'static> ApplicationPool<A> {
    const fn new(limit: usize) -> Self {
        Self {
            limit,
            state: Mutex::new(ApplicationPoolState {
                idle: Vec::new(),
                live: 0,
            }),
            available: Condvar::new(),
        }
    }

    fn lease(&'static self, build: impl FnOnce() -> Box<A>) -> ApplicationLease<A> {
        let application = {
            let mut state = self
                .available
                .wait_while(self.state.lock().unwrap(), |state| {
                    state.idle.is_empty() && state.live >= self.limit
                })
                .unwrap();
            let application = state.idle.pop();
            if application.is_none() {
                state.live += 1;
            }
            application
        };
        // Reserve the slot before building outside the lock. The lease
        // releases it even if construction panics.
        let mut lease = ApplicationLease {
            application,
            pool: self,
        };
        if lease.application.is_none() {
            lease.application = Some(build());
        }
        lease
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
        if thread::panicking() {
            drop(self.application.take());
            self.pool.state.lock().unwrap().live -= 1;
        } else {
            self.pool
                .state
                .lock()
                .unwrap()
                .idle
                .push(self.application.take().unwrap());
        }
        self.pool.available.notify_one();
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
pub(crate) struct Proved<V, K = Vec<u8>> {
    name: &'static str,
    slots: Mutex<BTreeMap<K, Arc<Mutex<Option<V>>>>>,
}

impl<V: Clone, K: Ord> Proved<V, K> {
    pub(crate) const fn new(name: &'static str) -> Self {
        Self {
            name,
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    fn get_keyed(&self, key: K, prove: impl FnOnce() -> V) -> V {
        let slot = {
            let mut slots = self.slots.lock().unwrap();
            Arc::clone(slots.entry(key).or_default())
        };
        let name = self.name;
        let mut stored = slot
            .lock()
            .unwrap_or_else(|_| panic!("{name} failed to prove"));
        if stored.is_none() {
            *stored = Some(prove());
        }
        stored.as_ref().unwrap().clone()
    }
}

impl<V: Clone> Proved<V> {
    pub(crate) fn get(&self, key: &[u8], prove: impl FnOnce(&mut StdRng) -> V) -> V {
        self.get_keyed(key.to_vec(), || prove(&mut keyed_rng(self.name, key)))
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
