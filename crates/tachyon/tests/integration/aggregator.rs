extern crate alloc;

use alloc::collections::BTreeSet;

use polynomials::AggregatorRank;
use ragu::{
    AcceleratedProver, Application, WalletRank,
    circuits::polynomials,
    pasta::Pasta,
    pcd::profile::{Aggregator, Decompression, Profiled},
};
use rand::{SeedableRng as _, rngs::StdRng};
use zcash_tachyon::{
    ActionSetPoly, Anchor, Bundle, Tachygram, TachygramSetPoly,
    stamp::{
        Compressed, Stamp,
        proof::{self, HEADER_SIZE},
    },
    value,
};

use super::fixtures::{
    mock_txid,
    wallet::{WalletSim, compressed, zero_action},
};

/// The set polynomial of a single bundle's tachygrams.
fn tachygrams(bundle: &Bundle<Stamp<Compressed>>) -> TachygramSetPoly {
    bundle
        .actions
        .iter()
        .flat_map(|action| <[Tachygram; 2]>::from(action.tachygrams))
        .chain([bundle.fee_auth])
        .collect()
}

/// Decompresses a single-bundle publication with the set polynomials of what
/// it covers.
fn decompressed(
    rng: &mut StdRng,
    app: &Application<
        '_,
        Profiled<Pasta, Aggregator<HEADER_SIZE>>,
        AggregatorRank,
        HEADER_SIZE,
        AcceleratedProver,
    >,
    bundle: &Bundle<Stamp<Compressed>>,
) -> Stamp<ragu::Proof<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>> {
    let actions = bundle
        .verify_covered(&[])
        .unwrap()
        .0
        .into_iter()
        .collect::<ActionSetPoly>();
    bundle
        .stamp
        .clone()
        .decompress(rng, app, &actions, &tachygrams(bundle))
        .unwrap()
}

#[test]
fn decompress_checks_the_proof_against_the_polynomials_only() {
    let rng = &mut StdRng::seed_from_u64(57);
    let wallet_app = proof::new_application::<Pasta, WalletRank>(()).unwrap();
    let app = proof::new_application::<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>(
        Decompression::new(*wallet_app, rng).unwrap(),
    )
    .unwrap();
    let wallet = app.context().wallet();
    let anchor = Anchor::random(rng);
    let host = compressed(wallet, &zero_action(wallet, anchor).1);
    let actions = host
        .verify_covered(&[])
        .unwrap()
        .0
        .into_iter()
        .collect::<ActionSetPoly>();

    let mut moved = host.stamp.clone();
    moved.anchor = Anchor::random(rng);
    moved
        .decompress(rng, &app, &actions, &tachygrams(&host))
        .unwrap_err();

    let imported = decompressed(rng, &app, &host);
    assert_eq!(imported.anchor, anchor);
    assert_eq!(imported.tachygram_set, host.stamp.tachygram_set);
    assert!(imported.adjuncts.is_empty());
}

#[test]
fn wallet_publications_merge_and_unmerge() {
    let rng = &mut StdRng::seed_from_u64(58);
    let wallet_app = proof::new_application::<Pasta, WalletRank>(()).unwrap();
    let app = proof::new_application::<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>(
        Decompression::new(*wallet_app, rng).unwrap(),
    )
    .unwrap();
    let wallet = app.context().wallet();
    let owner = WalletSim::random(rng);
    let anchor = Anchor::random(rng);
    let (_, signed) = owner.bundle(
        wallet,
        anchor,
        &[],
        &[owner.random_note(10)],
        owner.random_note(0),
        value::Positive::ZERO,
    );
    let left = compressed(wallet, &signed);
    let right = compressed(wallet, &zero_action(wallet, anchor).1);
    let left_work = decompressed(rng, &app, &left);
    let right_work = decompressed(rng, &app, &right);
    let (digests, commitment) = left.verify_covered(&[]).unwrap();
    let mut union = digests.clone();
    union.push(right.fee.digest(right.fee_auth));
    let id = mock_txid(&right);

    // The merge step equates the two anchors, so transactions at different
    // anchors merge into a proof that does not verify.
    let other_anchor = Anchor::random(rng);
    let elsewhere = compressed(wallet, &zero_action(wallet, other_anchor).1);
    let elsewhere_work = decompressed(rng, &app, &elsewhere);
    let mut across = digests.clone();
    across.push(elsewhere.fee.digest(elsewhere.fee_auth));
    let mismatched = left_work
        .clone()
        .merge(rng, &app, elsewhere_work, mock_txid(&elsewhere))
        .unwrap()
        .rerandomize(rng, &app)
        .unwrap()
        .compress(rng, &app)
        .unwrap();
    assert!(!mismatched.verify_proof(rng, &app, across).unwrap());

    let merged = left_work.merge(rng, &app, right_work.clone(), id).unwrap();
    assert_eq!(merged.anchor, anchor);
    assert_eq!(merged.adjuncts, BTreeSet::from([id]));
    let mut published = merged
        .clone()
        .rerandomize(rng, &app)
        .unwrap()
        .compress(rng, &app)
        .unwrap();
    assert_eq!(published.adjuncts, BTreeSet::from([id]));
    assert!(
        published
            .verify_proof(rng, &app, union.iter().copied())
            .unwrap()
    );
    assert!(
        !published
            .verify_proof(rng, &app, digests.iter().copied())
            .unwrap()
    );
    published.tachygram_set = commitment;
    assert!(!published.verify_proof(rng, &app, union).unwrap());

    let quotient = merged.unmerge(rng, &app, right_work, id).unwrap();
    assert!(quotient.adjuncts.is_empty());
    let remainder = quotient
        .rerandomize(rng, &app)
        .unwrap()
        .compress(rng, &app)
        .unwrap();
    assert_eq!(remainder.tachygram_set, commitment);
    assert!(remainder.verify_proof(rng, &app, digests).unwrap());
}

#[test]
fn merge_and_unmerge_keep_a_repeated_root_with_multiplicity() {
    let rng = &mut StdRng::seed_from_u64(61);
    let wallet_app = proof::new_application::<Pasta, WalletRank>(()).unwrap();
    let app = proof::new_application::<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>(
        Decompression::new(*wallet_app, rng).unwrap(),
    )
    .unwrap();
    let wallet = app.context().wallet();
    let owner = WalletSim::random(rng);
    let anchor = Anchor::random(rng);
    let output = owner.random_note(10);
    // Two bundles output the same note, so both cover its commitment.
    let with_output = || {
        let (_, signed) = owner.bundle(
            wallet,
            anchor,
            &[],
            &[output],
            owner.random_note(0),
            value::Positive::ZERO,
        );
        compressed(wallet, &signed)
    };
    let (first, second) = (with_output(), with_output());
    let first_work = decompressed(rng, &app, &first);
    let second_work = decompressed(rng, &app, &second);
    let roots = |bundle: &Bundle<Stamp<Compressed>>| {
        let (first_member, second_member) = bundle.actions[0].tachygrams;
        [first_member, second_member, bundle.fee_auth]
    };
    let shared = roots(&first)
        .into_iter()
        .filter(|root| roots(&second).contains(root))
        .count();
    assert_ne!(shared, 0);

    let id = mock_txid(&second);
    let product = first_work
        .merge(rng, &app, second_work.clone(), id)
        .unwrap();
    assert_eq!(
        product
            .clone()
            .rerandomize(rng, &app)
            .unwrap()
            .compress(rng, &app)
            .unwrap()
            .tachygram_set,
        roots(&first)
            .into_iter()
            .chain(roots(&second))
            .collect::<TachygramSetPoly>()
            .commit()
    );
    let published = product
        .unmerge(rng, &app, second_work, id)
        .unwrap()
        .rerandomize(rng, &app)
        .unwrap()
        .compress(rng, &app)
        .unwrap();
    let (digests, commitment) = first.verify_covered(&[]).unwrap();
    assert_eq!(published.tachygram_set, commitment);
    assert!(published.verify_proof(rng, &app, digests).unwrap());
}

#[test]
fn untouched_wallet_import_verifies_after_aggregator_compression() {
    let rng = &mut StdRng::seed_from_u64(59);
    let wallet_app = proof::new_application::<Pasta, WalletRank>(()).unwrap();
    let app = proof::new_application::<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>(
        Decompression::new(*wallet_app, rng).unwrap(),
    )
    .unwrap();
    let wallet = app.context().wallet();
    let anchor = Anchor::random(rng);
    let body = compressed(wallet, &zero_action(wallet, anchor).1);
    let stamp = decompressed(rng, &app, &body)
        .rerandomize(rng, &app)
        .unwrap()
        .compress(rng, &app)
        .unwrap();
    assert!(
        stamp
            .verify_proof(rng, &app, body.verify_covered(&[]).unwrap().0)
            .unwrap()
    );
}
