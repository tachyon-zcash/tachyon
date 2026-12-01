extern crate alloc;

use alloc::{vec, vec::Vec};
use core::ops::Mul;

use derive_more::{AsRef, Debug, Eq as TotalEq, From, Into, PartialEq};
use ragu::{
    Cycle as _, Polynomial, Rank as _, WalletRank,
    pasta::Pasta,
    udon::{
        curve::Projective as _,
        exec::{ExecutionOptions, SerialExecutor},
        fft::{Domain, Expansion, Transform},
        field::Field as _,
    },
};

use crate::{
    collections::indexed_multiset,
    nullifier::Nullifier,
    pasta,
    pasta::{EqAffine, Fp},
    primitives::{EpochIndex, PolySlot, RankExceeded},
};

/// Pedersen commitment to a nullifier sequence.
///
/// Under the [accumulator assumption](super::sets#injectivity), the
/// commitment determines its [`NfSeqPoly`].
#[derive(Clone, Copy, Debug, From, Into, PartialEq, TotalEq)]
pub struct NfSeqCommit(EqAffine);

/// A nullifier sequence multiplies one [indexed
/// factor](crate::collections::indexed_multiset#injectivity) per `(epoch,
/// nullifier)` and determines that multiset. This type accepts any polynomial;
/// the header specifies what occupies its slot.
#[derive(AsRef, Clone, Debug, Into)]
pub struct NfSeqPoly(Polynomial<Fp, WalletRank>);

impl NfSeqPoly {
    /// Names this polynomial in a header that carries one.
    pub const SLOT: PolySlot<Self> = PolySlot::new();

    /// Build the sequence polynomial for one contiguous run: the members of
    /// the consecutive epochs starting at `epoch_start`.
    ///
    /// # Errors
    ///
    /// Returns [`RankExceeded`] if the sequence, three coefficients per
    /// nullifier and one more, does not fit `WalletRank`.
    #[expect(
        clippy::integer_division,
        clippy::integer_division_remainder_used,
        reason = "the most nullifiers that fit: three coefficients each, plus one"
    )]
    pub fn new(epoch_start: EpochIndex, nfs: &[Nullifier]) -> Result<Self, RankExceeded> {
        // Counted before encoding, which is quadratic in the nullifiers.
        if nfs.len() > (WalletRank::num_coeffs() - 1) / 3 {
            return Err(RankExceeded);
        }
        RankExceeded::polynomial_from_coeffs(indexed_multiset::encode(
            (epoch_start.into()..).zip(nfs.iter().copied().map(Fp::from)),
        ))
        .map(Self)
    }

    /// Deterministic (untrapdoored) commitment to the sequence polynomial.
    #[must_use]
    pub fn commit(&self) -> NfSeqCommit {
        NfSeqCommit(
            self.0
                .commit(Pasta::host_generators(pasta::baked()))
                .to_affine(),
        )
    }

    /// The coefficients of the product, from the constant term up.
    #[expect(
        clippy::expect_used,
        reason = "each factor fits WalletRank, so the FFT domain fits the product and expands onto itself"
    )]
    fn product_coeffs(self, rhs: Self) -> Vec<Fp> {
        let [left, right] = [self.0, rhs.0].map(|poly| {
            let mut coeffs: Vec<Fp> = poly.iter_coeffs().collect();
            coeffs.truncate(
                coeffs
                    .iter()
                    .rposition(|coeff| coeff != &Fp::ZERO)
                    .map_or(0, |idx| idx + 1),
            );
            coeffs
        });
        if left.is_empty() || right.is_empty() {
            return Vec::new();
        }

        let result_len = left.len() + right.len() - 1;
        let size = result_len.next_power_of_two();
        let transform = Transform::new(
            Domain::for_size(size)
                .expect("the product fits the FFT domain")
                .subgroup(),
        );
        let expansion = Expansion::new(transform, transform.domain(), None)
            .expect("a subgroup expands onto itself");
        let options = ExecutionOptions::default();
        let mut coeffs = vec![Fp::ZERO; 2 * size];
        let (product, factor) = Fp::as_slice_mut(&mut coeffs).split_at_mut(size);
        expansion
            .coefficients(
                Fp::as_slice(&right),
                factor,
                options,
                &SerialExecutor,
                &mut [],
            )
            .expect("the factor fits the FFT domain");
        expansion
            .short_product(
                Fp::as_slice(&left),
                expansion.view(factor),
                product,
                options,
                &SerialExecutor,
                &mut [],
            )
            .expect("the product fits the FFT domain");
        transform
            .inverse(product, options, &SerialExecutor, &mut [])
            .expect("the serial inverse needs no scratch");
        coeffs.truncate(result_len);
        coeffs
    }
}

impl Mul for NfSeqPoly {
    type Output = Result<Self, RankExceeded>;

    /// Multiset union: the product of two sequences' member multisets.
    ///
    /// # Errors
    ///
    /// Returns [`RankExceeded`] if the product does not fit `WalletRank`.
    fn mul(self, rhs: Self) -> Result<Self, RankExceeded> {
        RankExceeded::polynomial_from_coeffs(self.product_coeffs(rhs)).map(Self)
    }
}

#[cfg(test)]
mod tests;
