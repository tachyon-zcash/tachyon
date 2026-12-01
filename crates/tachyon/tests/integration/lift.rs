extern crate alloc;

use alloc::vec;

use ragu::{
    AcceleratedProver, Application, Pcd,
    circuits::polynomials,
    pasta::Pasta,
    pcd::profile::{Aggregator, Profiled},
};
use rand::{SeedableRng as _, rngs::StdRng};
use zcash_tachyon::{
    ActionSetPoly, Anchor, BlockHeight, Tachygram, TachygramSetPoly,
    stamp::proof::{HEADER_SIZE, pool},
    value, witness,
};

use super::fixtures::{
    aggregator::{aggregator, import_span},
    pool::{PoolSim, random_block},
    wallet::WalletSim,
};

fn check_lift(
    rng: &mut StdRng,
    app: &Application<
        '_,
        Profiled<Pasta, Aggregator<HEADER_SIZE>>,
        polynomials::AggregatorRank,
        HEADER_SIZE,
        AcceleratedProver,
    >,
    start: Anchor,
    end: Anchor,
    spans: Vec<
        Pcd<
            Profiled<Pasta, Aggregator<HEADER_SIZE>>,
            polynomials::AggregatorRank,
            pool::AnchorSpan,
        >,
    >,
    valid: bool,
) {
    let wallet = app.context().wallet();
    let owner = WalletSim::random(rng);
    let (_, signed) = owner.bundle(
        wallet,
        start,
        &[],
        &[owner.random_note(10)],
        owner.random_note(0),
        value::Positive::ZERO,
    );
    let stamp = signed
        .stamp
        .clone()
        .rerandomize(rng, wallet)
        .unwrap()
        .compress(rng, wallet)
        .unwrap();
    let body = signed.with_stamp(stamp);
    let (digests, tachygrams) = body.verify_covered(&[]).unwrap();
    let action_set = digests.iter().copied().collect::<ActionSetPoly>();
    let tachygram_set = body
        .actions
        .iter()
        .flat_map(|action| <[Tachygram; 2]>::from(action.tachygrams))
        .chain([body.fee_auth])
        .collect::<TachygramSetPoly>();
    let adjuncts = body.stamp.adjuncts.clone();
    let imported = body
        .stamp
        .decompress(rng, app, &action_set, &tachygram_set)
        .unwrap();

    let unchanged = imported.lift(rng, app, vec![]).unwrap();
    assert_eq!(unchanged.anchor, start);

    let lifted = unchanged.lift(rng, app, spans).unwrap();
    assert_eq!(lifted.anchor, end);
    assert_eq!(lifted.adjuncts, adjuncts);
    let publication = lifted
        .rerandomize(rng, app)
        .unwrap()
        .compress(rng, app)
        .unwrap();
    assert_eq!(publication.anchor, end);
    assert_eq!(publication.tachygram_set, tachygrams);
    assert_eq!(publication.verify_proof(rng, app, digests).unwrap(), valid);
}

#[test]
fn aggregator_lifts_over_imported_wallet_spans() {
    let rng = &mut StdRng::seed_from_u64(641);
    let app = aggregator();
    let mut chain = PoolSim::genesis_with(random_block(rng, 2, 1));
    chain.advance(3, |_| random_block(rng, 2, 1));
    let [start, middle, end, next] = [0, 1, 2, 3].map(|i| chain.block(BlockHeight(i)).anchor());
    let fused = import_span(rng, &app, &chain, BlockHeight(1), BlockHeight(2));
    let seed = import_span(rng, &app, &chain, BlockHeight(3), BlockHeight(3));

    check_lift(rng, &app, end, next, vec![seed.clone()], true);
    for (anchor, valid) in [(start, true), (middle, true), (next, false)] {
        check_lift(rng, &app, anchor, end, vec![fused.clone()], valid);
    }
    check_lift(
        rng,
        &app,
        start,
        next,
        vec![fused.clone(), seed.clone()],
        true,
    );
    let witness = witness::anchor_span_fuse((*fused.data(), *seed.data()), &[middle, end], &[next]);
    let (joined, ()) = app
        .fuse(rng, pool::AnchorSpanFuse, witness, fused, seed)
        .unwrap();
    check_lift(rng, &app, start, next, vec![joined], true);
}

#[test]
fn aggregator_seed_reaches_wallet_endpoint_and_lifts() {
    let rng = &mut StdRng::seed_from_u64(642);
    let app = aggregator();
    let chain = PoolSim::genesis_with(random_block(rng, 2, 1));
    let height = BlockHeight(0);
    let wallet_span = chain.anchor_span(app.context().wallet(), height..=height);
    let (start, end) = *wallet_span.data();
    let witness = witness::anchor_span_seed(
        ((), ()),
        start,
        height.epoch(),
        &chain.block(height).stamps[0].1,
    );
    let (span, ()) = app.seed(rng, pool::AnchorSpanSeed, witness).unwrap();
    assert_eq!(*span.data(), (start, end));
    let rerandomized = app.rerandomize(span.clone(), &mut *rng).unwrap();
    assert!(
        app.verify_compressed(&app.compress(&rerandomized, &mut *rng).unwrap())
            .unwrap()
    );
    check_lift(rng, &app, start, end, vec![span], true);
}
