use derive_more::{Debug, Eq as TotalEq, PartialEq};

use crate::{action, fee};

/// An action's or a fee's descriptor. Rule D forbids a repeat of either within
/// a block.
#[derive(Clone, Copy, Debug, PartialEq, TotalEq, PartialOrd, Ord)]
pub enum Descriptor {
    /// An action's `(cv, rk)`.
    Action(action::Descriptor),
    /// A bundle's `(cv_feemax, v_fee)`.
    Fee(fee::Descriptor),
}
