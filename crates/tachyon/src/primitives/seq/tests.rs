use super::*;

/// The most nullifiers whose sequence fits: three coefficients each, and one.
#[expect(
    clippy::integer_division,
    clippy::integer_division_remainder_used,
    reason = "the most whole nullifiers that fit"
)]
fn capacity() -> usize {
    (WalletRank::num_coeffs() - 1) / 3
}

fn nullifiers(count: usize) -> Vec<Nullifier> {
    (1..=u64::try_from(count).unwrap())
        .map(|nf| Nullifier::from(Fp::from(nf)))
        .collect()
}

#[test]
fn new_fits_its_capacity_and_rejects_one_more() {
    let nfs = nullifiers(capacity() + 1);
    let (fits, _) = nfs.split_at(capacity());
    NfSeqPoly::new(EpochIndex::new(0), fits).unwrap();
    assert_eq!(
        NfSeqPoly::new(EpochIndex::new(0), &nfs).err(),
        Some(RankExceeded)
    );
}

#[test]
#[expect(
    clippy::integer_division,
    clippy::integer_division_remainder_used,
    reason = "just over half the capacity per factor"
)]
fn product_over_capacity_is_rejected() {
    let half = capacity() / 2 + 1;
    let nfs = nullifiers(2 * half);
    let (left_nfs, right_nfs) = nfs.split_at(half);
    let left = NfSeqPoly::new(EpochIndex::new(0), left_nfs).unwrap();
    let right = NfSeqPoly::new(EpochIndex::new(u32::try_from(half).unwrap()), right_nfs).unwrap();
    assert_eq!((left * right).err(), Some(RankExceeded));
}
