//! Pasta field and curve types, and the Pasta cycle under any profile.
//!
//! These name Udon's adapter types directly. Ragu's `pasta` aliases resolve
//! to the same types through Ragu's `Cycle` projections, which derives on
//! Tachyon's newtypes cannot see through.

use ragu::{
    pasta::Pasta,
    pcd::profile,
    udon::{
        curve::{AffineAdapter, Pallas, ProjectiveAdapter, Vesta},
        field::{FieldAdapter, PallasBase, PallasScalar},
    },
};

/// The Pallas base field.
pub type Fp = FieldAdapter<PallasBase>;

/// The Pallas scalar field.
pub type Fq = FieldAdapter<PallasScalar>;

/// Pallas in projective coordinates.
pub type Ep = ProjectiveAdapter<Pallas>;

/// Pallas in affine coordinates, including identity.
pub type EpAffine = AffineAdapter<Pallas>;

/// Vesta in projective coordinates.
pub type Eq = ProjectiveAdapter<Vesta>;

/// Vesta in affine coordinates, including identity.
pub type EqAffine = AffineAdapter<Vesta>;

/// The Pasta cycle under any profile: `Pasta` and every `Profiled<Pasta, P>`.
///
/// A cycle is Pasta when it is a profile of Pasta: its fields, curves and
/// setup are Pasta's. Ragu states that through `Base`, but a generic cycle
/// does not expose its base's types, so this trait restates the two fields
/// that define the cycle and the setup it proves under, each as Pasta's own.
/// The curves are the curves over those fields; a caller that touches a
/// curve names it, as in `Cycle<HostCurve = EqAffine>`.
pub trait Cycle:
    profile::ProfiledCycle<
        Base = Pasta,
        CircuitField = <Pasta as ragu::Cycle>::CircuitField,
        ScalarField = <Pasta as ragu::Cycle>::ScalarField,
        Params = <Pasta as ragu::Cycle>::Params,
    >
{
}

impl<C> Cycle for C where
    C: profile::ProfiledCycle<
            Base = Pasta,
            CircuitField = <Pasta as ragu::Cycle>::CircuitField,
            ScalarField = <Pasta as ragu::Cycle>::ScalarField,
            Params = <Pasta as ragu::Cycle>::Params,
        >
{
}

pub(crate) use ragu::pcd::pasta::baked;
