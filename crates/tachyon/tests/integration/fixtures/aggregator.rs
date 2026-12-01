//! The aggregator's side of the workflow: each wallet bundle is compressed for
//! publication, decompressed at aggregator rank, and merged, unmerged and
//! lifted there.

use polynomials::AggregatorRank;
use ragu::{
    AcceleratedProver, Application, Pcd, WalletRank,
    circuits::polynomials,
    pasta::Pasta,
    pcd::profile::{Aggregator, Decompression, Profiled},
};
use rand::rngs::StdRng;
use zcash_tachyon::{
    BlockHeight,
    stamp::proof::{HEADER_SIZE, new_application, pool},
};

use super::{ApplicationLease, ApplicationPool, keyed_rng, pool::PoolSim};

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
