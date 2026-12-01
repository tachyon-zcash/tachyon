//! The aggregator's side of the workflow: each wallet bundle is compressed for
//! publication, decompressed at aggregator rank, and merged, unmerged and
//! lifted there.

extern crate alloc;

use alloc::{collections::BTreeSet, vec::Vec};
use core::hash::{Hash as _, Hasher as _};
use std::hash::DefaultHasher;

use polynomials::AggregatorRank;
use ragu::{
    AcceleratedProver, Application, Pcd, WalletRank,
    circuits::polynomials,
    pasta::Pasta,
    pcd::profile::{Aggregator, Decompression, Profiled},
};
use rand::{SeedableRng as _, rngs::StdRng};
use zcash_tachyon::{
    BlockHeight, Bundle, Tachygram, TachygramSetCommit, VerificationError,
    stamp::{
        Stamp, Uncompressed,
        proof::{HEADER_SIZE, new_application, pool},
    },
};

use super::{
    ApplicationLease, ApplicationPool, Proved, keyed_rng, mock_sighash, mock_txid,
    pool::PoolSim,
    wallet::{compressed, stamp_key},
};

/// Tests that need a separate wallet application must lease it first.
pub fn aggregator() -> ApplicationLease<
    Application<
        'static,
        Profiled<Pasta, Aggregator<HEADER_SIZE>>,
        AggregatorRank,
        HEADER_SIZE,
        AcceleratedProver,
    >,
> {
    static APPLICATIONS: ApplicationPool<
        Application<
            'static,
            Profiled<Pasta, Aggregator<HEADER_SIZE>>,
            AggregatorRank,
            HEADER_SIZE,
            AcceleratedProver,
        >,
    > = ApplicationPool::new(1);
    APPLICATIONS.lease(|| {
        let wallet = new_application::<Pasta, WalletRank>(()).unwrap();
        let context = Decompression::new(*wallet, &mut keyed_rng("aggregator", &[])).unwrap();
        new_application::<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>(context)
            .unwrap()
    })
}

/// The bundle as the aggregator holds it after decompressing its publication.
pub(crate) fn imported(
    app: &Application<
        'static,
        Profiled<Pasta, Aggregator<HEADER_SIZE>>,
        AggregatorRank,
        HEADER_SIZE,
        AcceleratedProver,
    >,
    bundle: &Bundle<Stamp<Uncompressed>>,
) -> Stamp<ragu::Proof<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>, BTreeSet<[u8; 32]>>
{
    static IMPORTED: Proved<
        Stamp<
            ragu::Proof<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>,
            BTreeSet<[u8; 32]>,
        >,
    > = Proved::new("imported_stamp");
    IMPORTED.get(&stamp_key(bundle), |rng| {
        let body = compressed(app.context().wallet(), bundle);
        let actions = body.verify_covered().unwrap().0.into_iter().collect();
        let tachygrams = body
            .actions
            .iter()
            .flat_map(|action| <[Tachygram; 2]>::from(action.tachygrams))
            .chain([body.fee_auth])
            .collect();
        body.stamp
            .decompress(rng, app, &actions, &tachygrams)
            .unwrap()
    })
}

/// `left` with `right` merged into it under the aggregator profile, listing
/// `right`'s txid.
pub(crate) fn aggregated(
    app: &Application<
        'static,
        Profiled<Pasta, Aggregator<HEADER_SIZE>>,
        AggregatorRank,
        HEADER_SIZE,
        AcceleratedProver,
    >,
    left: &Bundle<Stamp<Uncompressed>>,
    right: &Bundle<Stamp<Uncompressed>>,
) -> Stamp<ragu::Proof<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>, BTreeSet<[u8; 32]>>
{
    static AGGREGATED: Proved<
        Stamp<
            ragu::Proof<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>,
            BTreeSet<[u8; 32]>,
        >,
        (Vec<u8>, Vec<u8>, [u8; 32]),
    > = Proved::new("aggregated_stamp");
    let right_txid = mock_txid(right);
    let key = (stamp_key(left), stamp_key(right), right_txid);
    let mut seed = DefaultHasher::new();
    (AGGREGATED.name, &key).hash(&mut seed);
    AGGREGATED.get_keyed(key, || {
        let rng = &mut StdRng::seed_from_u64(seed.finish());
        imported(app, left)
            .merge(rng, app, imported(app, right), right_txid)
            .unwrap()
    })
}

/// Compress `stamp` and verify it as `host`'s publication covering `adjuncts`.
pub(crate) fn verify_on(
    app: &Application<
        'static,
        Profiled<Pasta, Aggregator<HEADER_SIZE>>,
        AggregatorRank,
        HEADER_SIZE,
        AcceleratedProver,
    >,
    rng: &mut StdRng,
    host: &Bundle<Stamp<Uncompressed>>,
    stamp: Stamp<
        ragu::Proof<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>,
        BTreeSet<[u8; 32]>,
    >,
    adjuncts: &[&Bundle<()>],
) -> Result<TachygramSetCommit, VerificationError> {
    let published = stamp
        .rerandomize(rng, app)
        .map_err(VerificationError::Proof)?
        .compress(rng, app)
        .map_err(VerificationError::Proof)?;
    publication(host, published).verify(rng, app, &mock_sighash(host.commitment()), adjuncts)
}

/// `host`'s body carrying `stamp`, as a block or mempool carries it.
pub(crate) fn publication(
    host: &Bundle<Stamp<Uncompressed>>,
    stamp: zcash_tachyon::Aggregate,
) -> Bundle<zcash_tachyon::Aggregate> {
    host.clone().with_stamp(stamp)
}

/// The wallet compresses a span of `chain`, and the aggregator imports it with
/// the endpoints, members and absorbed tachygrams it reads from history.
pub(crate) fn import_span(
    rng: &mut StdRng,
    app: &Application<
        '_,
        Profiled<Pasta, Aggregator<HEADER_SIZE>>,
        AggregatorRank,
        HEADER_SIZE,
        AcceleratedProver,
    >,
    chain: &PoolSim,
    first: BlockHeight,
    last: BlockHeight,
) -> Pcd<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank, pool::AnchorSpan> {
    let wallet = app.context().wallet();
    let span = chain.anchor_span(wallet, first..=last);
    let rerandomized = wallet.rerandomize(span, &mut *rng).unwrap();
    let (frame, _) = wallet
        .compress(&rerandomized, &mut *rng)
        .unwrap()
        .into_parts();

    let members = chain.anchors_in(first..=last);
    let absorbed = if members.len() == 1 {
        chain.block(first).stamps[0].1.as_slice()
    } else {
        &[]
    };
    pool::AnchorSpan::decompress(
        rng,
        app,
        &frame,
        (chain.block(first).prev, chain.block(last).anchor()),
        &members,
        absorbed,
    )
    .unwrap()
}
