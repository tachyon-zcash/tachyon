//! Set polynomials, their accumulators and accumulator bridge hashes.
//!
//! # Injectivity
//!
//! An accumulator $\sum_j c_j G_j$ weights host generators by polynomial
//! coefficients without a blinding term. No discrete-log relation is known
//! among the host generators, so at the slot limit of $2^{14}$ coefficients,
//! each accumulator determines its polynomial and hence, for a [multiset],
//! its fewer than $2^{14}$ members.
//! The wrappers accept arbitrary polynomials and points.

extern crate alloc;

use alloc::vec::Vec;

use corez::io::{self, Read, Write};
use derive_more::{AsRef, Debug, Display, Eq as TotalEq, Error, From, Into, PartialEq};
use ragu::{
    Cycle as _, Polynomial, Rank as _, WalletRank,
    pasta::Pasta,
    udon::curve::{Affine as _, Projective as _},
};

use super::{ActionDigest, Anchor, PolySlot, Tachygram};
use crate::{
    collections::multiset,
    pasta,
    pasta::{EpAffine, EqAffine, Fp},
    serialization,
};

/// A polynomial would need more coefficients than `WalletRank` holds.
#[derive(Clone, Copy, Debug, Display, Error, PartialEq, TotalEq)]
#[display("polynomial exceeds WalletRank")]
pub struct RankExceeded;

impl RankExceeded {
    /// The polynomial with these coefficients, from the constant term up, if
    /// they fit `WalletRank`.
    pub(crate) fn polynomial_from_coeffs(
        coeffs: Vec<Fp>,
    ) -> Result<Polynomial<Fp, WalletRank>, Self> {
        if coeffs.len() > WalletRank::num_coeffs() {
            return Err(Self);
        }
        Ok(Polynomial::from_coeffs(coeffs))
    }

    /// The set polynomial of the members `iter` yields, if it fits
    /// `WalletRank`. Counts the members before encoding them: the polynomial
    /// has one more coefficient.
    fn set_polynomial(
        iter: impl IntoIterator<Item = Fp>,
    ) -> Result<Polynomial<Fp, WalletRank>, Self> {
        let members: Vec<Fp> = iter.into_iter().collect();
        if members.len() >= WalletRank::num_coeffs() {
            return Err(Self);
        }
        Self::polynomial_from_coeffs(multiset::encode(members))
    }
}

/// Accumulator of a tachygram set, the Pedersen commitment to its
/// [`TachygramSetPoly`] ([Injectivity](self#injectivity)).
#[derive(AsRef, Clone, Copy, Debug, From, Into, PartialEq, TotalEq)]
pub struct TachygramSetCommit(EqAffine);

/// Bridge hash of a tachygram accumulator as a Pallas point.
///
/// Committing to the accumulator's two coordinates under the nested generators,
/// a bridge hash determines the accumulator and its polynomial, assuming no
/// known discrete-log relation among those generators. Each accumulator has
/// many bridge hashes. Honest provers compute the canonical one via
/// [`bridge_hash`](crate::bridge_hash::bridge_hash) for [`Anchor::next_stamp`],
/// whereas steps read it as two wires not fixed before the challenge.
#[derive(Clone, Copy, Debug, From, Into, PartialEq, TotalEq)]
pub struct TachygramSetBridge(EpAffine);

impl TachygramSetCommit {
    /// Read as an affine point from the consensus wire format.
    ///
    /// # Errors
    ///
    /// Returns an error if reading fails, the point is not canonically
    /// encoded, or the point is the identity.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let point = serialization::read_eq_affine(&mut reader)?;
        if point.is_identity() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tachygram set commitment is the identity",
            ));
        }
        Ok(Self(point))
    }

    /// Write as an affine point to the consensus wire format.
    ///
    /// # Errors
    ///
    /// Returns an error if writing fails.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        serialization::write_eq_affine(&mut writer, &self.0)?;
        Ok(())
    }
}

impl Default for TachygramSetCommit {
    /// A commitment to an empty set.
    fn default() -> Self {
        TachygramSetPoly::default().commit()
    }
}

/// Accumulator of a stamp's action-digest set, the Pedersen commitment to its
/// [`ActionSetPoly`] ([Injectivity](self#injectivity)).
#[derive(AsRef, Clone, Copy, Debug, From, Into, PartialEq, TotalEq)]
pub struct ActionSetCommit(EqAffine);

/// Accumulator of an anchor span's member set, the Pedersen commitment to
/// its [`AnchorSetPoly`] ([Injectivity](self#injectivity)).
#[derive(AsRef, Clone, Copy, Debug, From, Into, PartialEq, TotalEq)]
pub struct AnchorSetCommit(EqAffine);

/// Set polynomial of a tachygram set.
///
/// Members are [`Tachygram`] values from one stamp, or from the multiset sum of
/// several stamps when a step multiplies their polynomials.
#[derive(AsRef, Clone, Debug, Into)]
pub struct TachygramSetPoly(Polynomial<Fp, WalletRank>);

/// Set polynomial of a stamp's [`ActionDigest`] and fee digest set.
#[derive(AsRef, Clone, Debug, Into)]
pub struct ActionSetPoly(Polynomial<Fp, WalletRank>);

/// Set polynomial of an anchor span's member [`Anchor`] set.
#[derive(AsRef, Clone, Debug, Into)]
pub struct AnchorSetPoly(Polynomial<Fp, WalletRank>);

impl AnchorSetPoly {
    /// Names this polynomial in a header that carries one.
    pub const SLOT: PolySlot<Self> = PolySlot::new();

    /// Deterministic (untrapdoored) commitment to the set polynomial.
    #[must_use]
    pub fn commit(&self) -> AnchorSetCommit {
        AnchorSetCommit(
            self.0
                .commit(Pasta::host_generators(pasta::baked()))
                .to_affine(),
        )
    }
}

impl FromIterator<Anchor> for Result<AnchorSetPoly, RankExceeded> {
    /// # Errors
    ///
    /// Returns [`RankExceeded`] if there are `WalletRank::num_coeffs()` or
    /// more members.
    fn from_iter<I: IntoIterator<Item = Anchor>>(iter: I) -> Self {
        RankExceeded::set_polynomial(iter.into_iter().map(Fp::from)).map(AnchorSetPoly)
    }
}

impl From<Anchor> for AnchorSetPoly {
    /// The set of one anchor.
    #[expect(clippy::expect_used, reason = "one member fits WalletRank")]
    fn from(anchor: Anchor) -> Self {
        Self(RankExceeded::set_polynomial([Fp::from(anchor)]).expect("one member fits WalletRank"))
    }
}

impl TachygramSetPoly {
    /// Names this polynomial in a header that carries one.
    pub const SLOT: PolySlot<Self> = PolySlot::new();

    /// Wraps an arbitrary polynomial, skipping set encoding, to exercise step
    /// inputs.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn arbitrary(poly: Polynomial<Fp, WalletRank>) -> Self {
        Self(poly)
    }

    /// Deterministic (untrapdoored) commitment to the set polynomial.
    #[must_use]
    pub fn commit(&self) -> TachygramSetCommit {
        TachygramSetCommit(
            self.0
                .commit(Pasta::host_generators(pasta::baked()))
                .to_affine(),
        )
    }
}

impl ActionSetPoly {
    /// Names this polynomial in a header that carries one.
    pub const SLOT: PolySlot<Self> = PolySlot::new();

    /// Deterministic (untrapdoored) commitment to the set polynomial.
    #[must_use]
    pub fn commit(&self) -> ActionSetCommit {
        ActionSetCommit(
            self.0
                .commit(Pasta::host_generators(pasta::baked()))
                .to_affine(),
        )
    }
}

impl FromIterator<ActionDigest> for Result<ActionSetPoly, RankExceeded> {
    /// # Errors
    ///
    /// Returns [`RankExceeded`] if there are `WalletRank::num_coeffs()` or
    /// more members.
    fn from_iter<I: IntoIterator<Item = ActionDigest>>(iter: I) -> Self {
        RankExceeded::set_polynomial(iter.into_iter().map(Fp::from)).map(ActionSetPoly)
    }
}

impl From<ActionDigest> for ActionSetPoly {
    /// The set of one action digest.
    #[expect(clippy::expect_used, reason = "one member fits WalletRank")]
    fn from(digest: ActionDigest) -> Self {
        Self(RankExceeded::set_polynomial([Fp::from(digest)]).expect("one member fits WalletRank"))
    }
}

impl FromIterator<Tachygram> for Result<TachygramSetPoly, RankExceeded> {
    /// # Errors
    ///
    /// Returns [`RankExceeded`] if there are `WalletRank::num_coeffs()` or
    /// more members.
    fn from_iter<I: IntoIterator<Item = Tachygram>>(iter: I) -> Self {
        RankExceeded::set_polynomial(iter.into_iter().map(Fp::from)).map(TachygramSetPoly)
    }
}

impl Default for TachygramSetPoly {
    /// The empty set.
    #[expect(clippy::expect_used, reason = "the empty set fits WalletRank")]
    fn default() -> Self {
        Self(RankExceeded::set_polynomial([]).expect("the empty set fits WalletRank"))
    }
}

impl From<Tachygram> for TachygramSetPoly {
    /// The set of one tachygram.
    #[expect(clippy::expect_used, reason = "one member fits WalletRank")]
    fn from(tachygram: Tachygram) -> Self {
        Self(
            RankExceeded::set_polynomial([Fp::from(tachygram)])
                .expect("one member fits WalletRank"),
        )
    }
}

impl From<(Tachygram, Tachygram)> for TachygramSetPoly {
    /// The set of two tachygrams.
    #[expect(clippy::expect_used, reason = "two members fit WalletRank")]
    fn from((first, second): (Tachygram, Tachygram)) -> Self {
        Self(
            RankExceeded::set_polynomial([Fp::from(first), Fp::from(second)])
                .expect("two members fit WalletRank"),
        )
    }
}

#[cfg(test)]
mod tests;
