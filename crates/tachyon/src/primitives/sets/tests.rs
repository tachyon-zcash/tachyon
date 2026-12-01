use super::*;

fn members(count: usize) -> impl Iterator<Item = Tachygram> {
    (1..=u64::try_from(count).unwrap()).map(|member| Tachygram::from(Fp::from(member)))
}

#[test]
fn a_set_fits_one_member_fewer_than_the_coefficients() {
    members(WalletRank::num_coeffs() - 1)
        .collect::<Result<TachygramSetPoly, RankExceeded>>()
        .unwrap();
}

#[test]
fn a_set_rejects_as_many_members_as_coefficients() {
    assert_eq!(
        members(WalletRank::num_coeffs())
            .collect::<Result<TachygramSetPoly, RankExceeded>>()
            .err(),
        Some(RankExceeded)
    );
}
