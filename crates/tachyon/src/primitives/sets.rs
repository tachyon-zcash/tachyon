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

use alloc::{vec, vec::Vec};
use core::{
    iter,
    ops::{Div, Mul},
};

use corez::io::{self, Read, Write};
use derive_more::{AsRef, Debug, Eq as TotalEq, From, Into, PartialEq};
use ragu::{
    Cycle as _, Pcd, Polynomial, Rank, WalletRank,
    header::{Has, Header},
    pasta::Pasta,
    udon::{
        curve::{Affine as _, Projective as _},
        exec::{ExecutionOptions, SerialExecutor},
        fft::{Domain, Expansion, Transform},
        field::Field as _,
        polynomial::divide_monic_in_place,
    },
};

use super::{ActionDigest, Anchor, PolySlot, Tachygram};
use crate::{
    collections::multiset,
    pasta,
    pasta::{EpAffine, EqAffine, Fp},
    serialization,
};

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
        iter::empty().collect::<TachygramSetPoly>().commit()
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

/// Set polynomial of a tachygram set (members encoded as roots).
///
/// Members are [`Tachygram`] values from one stamp, or from the multiset sum of
/// several stamps when a step multiplies their polynomials.
#[derive(AsRef, Clone, Debug, Into)]
pub struct TachygramSetPoly(Polynomial<Fp, WalletRank>);

/// Set polynomial with one root per [`ActionDigest`] or fee digest.
#[derive(AsRef, Clone, Debug, Into)]
pub struct ActionSetPoly(Polynomial<Fp, WalletRank>);

/// Set polynomial with one root per member [`Anchor`] of a span.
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

impl FromIterator<Anchor> for AnchorSetPoly {
    fn from_iter<I: IntoIterator<Item = Anchor>>(iter: I) -> Self {
        Self(multiset::encode(iter.into_iter().map(Fp::from)))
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

impl PolySlot<ActionSetPoly> {
    /// The action set polynomial `pcd` carries at this slot.
    #[expect(clippy::expect_used, reason = "Has::INDEX names one of the slots")]
    #[expect(
        clippy::unused_self,
        reason = "the slot names the polynomial by its type, as at HeaderInput::polynomial"
    )]
    pub(crate) fn read<C, R, H, I>(self, pcd: &Pcd<C, R, H>) -> ActionSetPoly
    where
        C: pasta::Cycle,
        R: Rank,
        H: Header<Fp>,
        H::OnlinePolyCommit: Has<Self, I>,
    {
        let coeffs = pcd
            .polynomials()
            .into_iter()
            .nth(<H::OnlinePolyCommit as Has<Self, I>>::INDEX)
            .expect("Has::INDEX names one of the slots");
        ActionSetPoly(Polynomial::from_coeffs(coeffs))
    }
}

impl PolySlot<TachygramSetPoly> {
    /// The tachygram set polynomial `pcd` carries at this slot.
    #[expect(clippy::expect_used, reason = "Has::INDEX names one of the slots")]
    #[expect(
        clippy::unused_self,
        reason = "the slot names the polynomial by its type, as at HeaderInput::polynomial"
    )]
    pub(crate) fn read<C, R, H, I>(self, pcd: &Pcd<C, R, H>) -> TachygramSetPoly
    where
        C: pasta::Cycle,
        R: Rank,
        H: Header<Fp>,
        H::OnlinePolyCommit: Has<Self, I>,
    {
        let coeffs = pcd
            .polynomials()
            .into_iter()
            .nth(<H::OnlinePolyCommit as Has<Self, I>>::INDEX)
            .expect("Has::INDEX names one of the slots");
        TachygramSetPoly(Polynomial::from_coeffs(coeffs))
    }
}

impl Mul for ActionSetPoly {
    type Output = Self;

    /// Multiset sum: the product of two set polynomials.
    ///
    /// # Panics
    ///
    /// If the product exceeds the polynomial coefficient cap.
    #[expect(
        clippy::expect_used,
        reason = "the FFT domain fits the product and expands onto itself"
    )]
    fn mul(self, rhs: Self) -> Self {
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
            return Self(Polynomial::new());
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
        Self(Polynomial::from_coeffs(coeffs))
    }
}

impl Div for ActionSetPoly {
    type Output = Self;

    /// Multiset difference: the quotient of the dividend's set polynomial by
    /// the divisor's, one occurrence removed per divisor occurrence. The
    /// remainder is discarded: a divisor that does not divide yields a
    /// polynomial whose proof does not verify.
    ///
    /// # Panics
    ///
    /// If the divisor is not monic; a set polynomial always is.
    #[expect(clippy::expect_used, reason = "a set polynomial is monic")]
    fn div(self, rhs: Self) -> Self {
        let [mut coeffs, divisor] = [self.0, rhs.0].map(|poly| {
            let mut coeffs: Vec<Fp> = poly.iter_coeffs().collect();
            coeffs.truncate(
                coeffs
                    .iter()
                    .rposition(|coeff| coeff != &Fp::ZERO)
                    .map_or(0, |idx| idx + 1),
            );
            coeffs
        });
        let remainder_len =
            divide_monic_in_place(Fp::as_slice_mut(&mut coeffs), Fp::as_slice(&divisor))
                .expect("a set polynomial is monic");
        Self(Polynomial::from_coeffs(coeffs.split_off(remainder_len)))
    }
}

impl Mul for TachygramSetPoly {
    type Output = Self;

    /// Multiset sum: the product of two set polynomials.
    ///
    /// # Panics
    ///
    /// If the product exceeds the polynomial coefficient cap.
    #[expect(
        clippy::expect_used,
        reason = "the FFT domain fits the product and expands onto itself"
    )]
    fn mul(self, rhs: Self) -> Self {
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
            return Self(Polynomial::new());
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
        Self(Polynomial::from_coeffs(coeffs))
    }
}

impl Div for TachygramSetPoly {
    type Output = Self;

    /// Multiset difference: the quotient of the dividend's set polynomial by
    /// the divisor's, one occurrence removed per divisor occurrence. The
    /// remainder is discarded: a divisor that does not divide yields a
    /// polynomial whose proof does not verify.
    ///
    /// # Panics
    ///
    /// If the divisor is not monic; a set polynomial always is.
    #[expect(clippy::expect_used, reason = "a set polynomial is monic")]
    fn div(self, rhs: Self) -> Self {
        let [mut coeffs, divisor] = [self.0, rhs.0].map(|poly| {
            let mut coeffs: Vec<Fp> = poly.iter_coeffs().collect();
            coeffs.truncate(
                coeffs
                    .iter()
                    .rposition(|coeff| coeff != &Fp::ZERO)
                    .map_or(0, |idx| idx + 1),
            );
            coeffs
        });
        let remainder_len =
            divide_monic_in_place(Fp::as_slice_mut(&mut coeffs), Fp::as_slice(&divisor))
                .expect("a set polynomial is monic");
        Self(Polynomial::from_coeffs(coeffs.split_off(remainder_len)))
    }
}

impl FromIterator<ActionDigest> for ActionSetPoly {
    fn from_iter<I: IntoIterator<Item = ActionDigest>>(iter: I) -> Self {
        Self(multiset::encode(iter.into_iter().map(Fp::from)))
    }
}

impl FromIterator<Tachygram> for TachygramSetPoly {
    fn from_iter<I: IntoIterator<Item = Tachygram>>(iter: I) -> Self {
        Self(multiset::encode(iter.into_iter().map(Fp::from)))
    }
}
