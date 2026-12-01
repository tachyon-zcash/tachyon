//! Utilities for preparing step witnesses.
//!
//! One function per [`Step`] with a non-empty witness: it assembles the step's
//! [`Witness`](Step::Witness) tuple from raw inputs (interpolating
//! nullifiers and tachygrams into the polynomials the step opens against),
//! ready to seed or fuse through the caller's application. Functions are named
//! after the step they serve. Steps with an empty `()` witness need no utility.

use alloc::collections::BTreeSet;

use ragu::{header::Header, pasta::Pasta, step::Step};

use crate::{
    constants::EVIDENCE_TREE_ARITY,
    entropy::ActionEntropy,
    fee,
    keys::{ProofAuthorizingKey, private},
    note::{self, Note},
    nullifier::Nullifier,
    pasta::Fp,
    primitives::{
        ActionDigest, ActionSetPoly, Anchor, EpochIndex, EvidenceTreeRoot, NfSeqPoly, QrClass,
        QrDiscriminant, QrProfile, QrSplit, RankExceeded, Tachygram, TachygramSetPoly, effect,
    },
    stamp::proof::{
        delegation::{NoteSeed, NullifierDerive, NullifierFuse},
        evidence::{EvidenceTreeDescend, EvidenceTreeOpen},
        output::OutputBind,
        pool::{AnchorSpanFuse, AnchorSpanSeed, UnspentBind, UnspentFuse, UnspentLift},
        qr::{
            QrBucketSeal, QrEmptyIntakeSeed, QrIntakeMerge, QrIntakeSplit, QrSideDescend,
            QrSideSelect, QrStampIntakeSeed, QrSummaryIntake, QrUnspentInit,
        },
        spend::SpendBind,
        spendable::SpendableInit,
        summary::{SummaryAdvance, SummarySeed},
        transaction::{
            ActionMerge, FeeFuse, FeeSeed, OutputAction, SpendAction, TransactionLift,
            TransactionMerge, TransactionUnmerge,
        },
    },
    value,
};

type StepLeft<S> = <<S as Step<Pasta>>::Left as Header<Fp>>::Data;

type StepRight<S> = <<S as Step<Pasta>>::Right as Header<Fp>>::Data;

type StepWitness<'src, S> = <S as Step<Pasta>>::Witness<'src>;

/// Prepare the witness for [`NoteSeed`]: `(value, psi, rcm, pak)`.
///
/// `note.pk` is not read; the step derives the payment key from `pak`.
#[must_use]
pub const fn note_seed(
    (_left, _right): (StepLeft<NoteSeed>, StepRight<NoteSeed>),
    note: Note,
    pak: ProofAuthorizingKey,
) -> StepWitness<'static, NoteSeed> {
    (note.value, note.psi, note.rcm, pak)
}

/// Prepare the witness for [`NullifierDerive`]: `(epoch_start, seq)`.
///
/// Reads `mk` off the seed header and lays the whole window out as the
/// sequence. `epoch_start` must be group-aligned. A longer span fuses
/// windows via [`NullifierFuse`].
///
/// # Panics
///
/// If `epoch_start` is not group-aligned, or the window would run past
/// `EPOCH_MAX`.
#[must_use]
pub fn nullifier_derive(
    (left, _right): (StepLeft<NullifierDerive>, StepRight<NullifierDerive>),
    epoch_start: EpochIndex,
) -> StepWitness<'static, NullifierDerive> {
    let (_cm, _note, mk) = left;
    #[expect(clippy::expect_used, reason = "one derivation window fits WalletRank")]
    let seq = NfSeqPoly::new(epoch_start, &mk.derive_window(epoch_start))
        .expect("one derivation window fits WalletRank");
    (epoch_start, seq)
}

/// Prepare the witness for [`NullifierFuse`]:
/// `(merged_seq,)`.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the merged sequence does not fit `WalletRank`.
pub fn nullifier_fuse(
    (left, _right): (StepLeft<NullifierFuse>, StepRight<NullifierFuse>),
    left_nfs: &[Nullifier],
    right_nfs: &[Nullifier],
) -> Result<StepWitness<'static, NullifierFuse>, RankExceeded> {
    let (_, left_epoch_start, ..) = left;
    let merged = [left_nfs, right_nfs].concat();
    Ok((NfSeqPoly::new(left_epoch_start, &merged)?,))
}

/// Prepare the witness for [`UnspentFuse`]:
/// `(combined_elapsed_seq,)`.
///
/// `left_elapsed` and `right_elapsed` are the halves' member lists, one per
/// covered epoch.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the combined sequence does not fit `WalletRank`.
pub fn unspent_fuse(
    (left, _right): (StepLeft<UnspentFuse>, StepRight<UnspentFuse>),
    left_elapsed: &[Nullifier],
    right_elapsed: &[Nullifier],
) -> Result<StepWitness<'static, UnspentFuse>, RankExceeded> {
    let (_, left_epoch_start, ..) = left;
    let combined = [left_elapsed, right_elapsed].concat();
    Ok((NfSeqPoly::new(left_epoch_start, &combined)?,))
}

/// Prepare the witness for [`UnspentBind`]:
/// `(complement_seq,)`.
///
/// `elapsed` is the unspent's member list, one per covered epoch. `window`
/// is the complete covering sequence, one member per epoch of the
/// derivation header's range; the complement is the window's runs on both
/// sides of the unspent's span, multiplied.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the complement does not fit `WalletRank`.
#[expect(
    clippy::as_conversions,
    reason = "the derivation header's range covers the window"
)]
pub fn unspent_bind(
    (left, right): (StepLeft<UnspentBind>, StepRight<UnspentBind>),
    window: &[Nullifier],
    elapsed: &[Nullifier],
) -> Result<StepWitness<'static, UnspentBind>, RankExceeded> {
    let (_, epoch_start, epoch_next, _) = left;
    let (_, nullifiers_epoch_start, ..) = right;
    let lo = u32::from(epoch_start - nullifiers_epoch_start) as usize;
    let (head, from_span) = window.split_at(lo);
    let (_span, tail) = from_span.split_at(elapsed.len());
    let complement_seq =
        (NfSeqPoly::new(nullifiers_epoch_start, head)? * NfSeqPoly::new(epoch_next, tail)?)?;
    Ok((complement_seq,))
}

/// Prepare the witness for [`SpendableInit`]:
/// `(anchor_prev, creation_set, creation_epoch)`.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the creation set does not fit `WalletRank`.
pub fn spendable_init(
    (_left, _right): (StepLeft<SpendableInit>, StepRight<SpendableInit>),
    anchor_prev: Anchor,
    creation_tgs: &[Tachygram],
    creation_epoch: EpochIndex,
) -> Result<StepWitness<'static, SpendableInit>, RankExceeded> {
    Ok((
        anchor_prev,
        creation_tgs
            .iter()
            .copied()
            .collect::<Result<_, RankExceeded>>()?,
        creation_epoch,
    ))
}

/// Prepare the witness for [`AnchorSpanSeed`]: `(anchor_start, epoch,
/// stamp_set)`.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the stamp set does not fit `WalletRank`.
pub fn anchor_span_seed(
    (_left, _right): (StepLeft<AnchorSpanSeed>, StepRight<AnchorSpanSeed>),
    anchor_start: Anchor,
    epoch: EpochIndex,
    tgs: &[Tachygram],
) -> Result<StepWitness<'static, AnchorSpanSeed>, RankExceeded> {
    Ok((
        anchor_start,
        epoch,
        tgs.iter().copied().collect::<Result<_, RankExceeded>>()?,
    ))
}

/// Prepare the witness for [`AnchorSpanFuse`]: `(combined,)`.
///
/// `left_members` and `right_members` are the members polynomials of the two
/// halves.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the combined set does not fit `WalletRank`.
pub fn anchor_span_fuse(
    (_left, _right): (StepLeft<AnchorSpanFuse>, StepRight<AnchorSpanFuse>),
    left_members: &[Anchor],
    right_members: &[Anchor],
) -> Result<StepWitness<'static, AnchorSpanFuse>, RankExceeded> {
    Ok((left_members
        .iter()
        .chain(right_members)
        .copied()
        .collect::<Result<_, RankExceeded>>()?,))
}

/// Prepare the witness for [`SummarySeed`]:
/// `(anchor_prev, epoch, stamp_set)`.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the stamp set does not fit `WalletRank`.
pub fn summary_seed(
    (_left, _right): (StepLeft<SummarySeed>, StepRight<SummarySeed>),
    anchor_prev: Anchor,
    epoch: EpochIndex,
    tgs: &[Tachygram],
) -> Result<StepWitness<'static, SummarySeed>, RankExceeded> {
    Ok((
        anchor_prev,
        epoch,
        tgs.iter().copied().collect::<Result<_, RankExceeded>>()?,
    ))
}

/// Prepare the witness for [`SummaryAdvance`]: `(extended, stamp)`.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the extended set does not fit `WalletRank`.
pub fn summary_advance(
    (_left, _right): (StepLeft<SummaryAdvance>, StepRight<SummaryAdvance>),
    acc_tgs: &[Tachygram],
    stamp_tgs: &[Tachygram],
) -> Result<StepWitness<'static, SummaryAdvance>, RankExceeded> {
    let extended = acc_tgs
        .iter()
        .chain(stamp_tgs.iter())
        .copied()
        .collect::<Result<_, RankExceeded>>()?;
    Ok((
        extended,
        stamp_tgs
            .iter()
            .copied()
            .collect::<Result<_, RankExceeded>>()?,
    ))
}

/// Prepare the witness for [`QrSummaryIntake`]: `(discriminant,)`.
#[must_use]
pub const fn qr_summary_intake(
    (_left, _right): (StepLeft<QrSummaryIntake>, StepRight<QrSummaryIntake>),
    discriminant: QrDiscriminant,
) -> StepWitness<'static, QrSummaryIntake> {
    (discriminant,)
}

/// Prepare the witness for [`QrStampIntakeSeed`]: `(anchor_prev, epoch,
/// discriminant, stamp_set)`.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the stamp set does not fit `WalletRank`.
pub fn qr_stamp_intake_seed(
    (_left, _right): (StepLeft<QrStampIntakeSeed>, StepRight<QrStampIntakeSeed>),
    anchor_prev: Anchor,
    epoch: EpochIndex,
    discriminant: QrDiscriminant,
    tgs: &[Tachygram],
) -> Result<StepWitness<'static, QrStampIntakeSeed>, RankExceeded> {
    Ok((
        anchor_prev,
        epoch,
        discriminant,
        tgs.iter().copied().collect::<Result<_, RankExceeded>>()?,
    ))
}

/// Prepare the witness for [`QrEmptyIntakeSeed`]: `(anchor, epoch,
/// discriminant)`.
#[must_use]
pub const fn qr_empty_intake_seed(
    (_left, _right): (StepLeft<QrEmptyIntakeSeed>, StepRight<QrEmptyIntakeSeed>),
    anchor: Anchor,
    epoch: EpochIndex,
    discriminant: QrDiscriminant,
) -> StepWitness<'static, QrEmptyIntakeSeed> {
    (anchor, epoch, discriminant)
}

/// Prepare the witness for [`QrIntakeMerge`]: `(merged,)`.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the merged set does not fit `WalletRank`.
pub fn qr_intake_merge(
    (_left, _right): (StepLeft<QrIntakeMerge>, StepRight<QrIntakeMerge>),
    left_tgs: &[Tachygram],
    right_tgs: &[Tachygram],
) -> Result<StepWitness<'static, QrIntakeMerge>, RankExceeded> {
    Ok((left_tgs
        .iter()
        .chain(right_tgs)
        .copied()
        .collect::<Result<_, RankExceeded>>()?,))
}

/// Prepare the witness for [`QrIntakeSplit`]: `(non_residue, residue)`.
///
/// `split` must be the intake's members split at
/// `discriminant.at(profile.depth)`. This helper does not check the members or
/// discriminant. The step checks the factors' product against the intake and
/// requires a non-unit intake opening.
///
/// # Errors
///
/// Returns [`RankExceeded`] if either side's set polynomial does not fit
/// `WalletRank`.
pub fn qr_intake_split(
    (_left, _right): (StepLeft<QrIntakeSplit>, StepRight<QrIntakeSplit>),
    split: &QrSplit,
) -> Result<StepWitness<'static, QrIntakeSplit>, RankExceeded> {
    split.factors()
}

/// Prepare the witness for [`QrSideSelect`]: `(interpolant, quotient)`.
///
/// `split` must be the intake's members split at
/// `discriminant.at(profile.depth)`. This helper prepares hints for the sibling
/// of `child` without checking the members or discriminant. [`QrSideSelect`]
/// checks the exceptional opening; [`QrSideDescend`] checks the sibling
/// identity at the header's own discriminant plus depth.
///
/// # Panics
///
/// Panics if a sibling member repeats or the sibling exceeds the class
/// decomposition capacity of `WalletRank`.
#[must_use]
pub fn qr_side_select(
    (_left, _right): (StepLeft<QrSideSelect>, StepRight<QrSideSelect>),
    split: &QrSplit,
    child: QrClass,
) -> StepWitness<'static, QrSideSelect> {
    #[expect(
        clippy::expect_used,
        reason = "repeated or over-rank sibling members are invalid input"
    )]
    split
        .class_decomposition(child.sibling())
        .expect("sibling has a repeated member or exceeds WalletRank")
}

/// Prepare the witness for [`QrSideDescend`]: `(class,)`.
#[must_use]
pub const fn qr_side_descend(
    (_left, _right): (StepLeft<QrSideDescend>, StepRight<QrSideDescend>),
    child: QrClass,
) -> StepWitness<'static, QrSideDescend> {
    (child,)
}

/// Prepare the witness for [`QrBucketSeal`]: `(anchor_final_prev)`.
///
/// `anchor_final_prev` is the final anchor of the preceding epoch, or
/// the zero anchor for epoch zero.
#[must_use]
pub const fn qr_bucket_seal(
    (_left, _right): (StepLeft<QrBucketSeal>, StepRight<QrBucketSeal>),
    anchor_final_prev: Anchor,
) -> StepWitness<'static, QrBucketSeal> {
    (anchor_final_prev,)
}

/// Prepare the witness for [`QrUnspentInit`]: `(value, path, roots, mask,
/// sequence)`.
///
/// `path` gives the value's class at each of the 32 depths, its QR path.
/// `roots` gives the class root witnessing each step of the path.
///
/// # Panics
///
/// Panics when the bucket's profile depth exceeds
/// [`QrProfile::MAX_DEPTH`](crate::primitives::QrProfile::MAX_DEPTH).
#[must_use]
pub fn qr_unspent_init(
    (left, _right): (StepLeft<QrUnspentInit>, StepRight<QrUnspentInit>),
    value: Tachygram,
) -> StepWitness<'static, QrUnspentInit> {
    let (epoch, _anchor_start, _anchor_next, discriminant, profile, _) = left;
    let (path, roots) = discriminant.classify_path(value);
    #[expect(clippy::expect_used, reason = "one nullifier fits WalletRank")]
    let seq =
        NfSeqPoly::new(epoch, &[Nullifier::from(value)]).expect("one nullifier fits WalletRank");
    (value, path, roots, profile.depth_mask(), seq)
}

/// Prepare the witness for [`EvidenceTreeDescend`]: `(path)`.
///
/// `path` runs outermost level first, one `(sides, children)` per level.
#[must_use]
pub const fn evidence_tree_descend(
    (_left, _right): (
        StepLeft<EvidenceTreeDescend>,
        StepRight<EvidenceTreeDescend>,
    ),
    path: [([bool; 2], [EvidenceTreeRoot; EVIDENCE_TREE_ARITY]); EvidenceTreeDescend::LEVELS],
) -> StepWitness<'static, EvidenceTreeDescend> {
    (path,)
}

/// Prepare the witness for [`EvidenceTreeOpen`]: `(profile, contents)`.
///
/// The pair is the preimage of the leaf the tree has descended to.
#[must_use]
pub const fn evidence_tree_open(
    (_left, _right): (StepLeft<EvidenceTreeOpen>, StepRight<EvidenceTreeOpen>),
    profile: QrProfile,
    contents: TachygramSetPoly,
) -> StepWitness<'static, EvidenceTreeOpen> {
    (profile, contents)
}

/// Prepare the witness for [`UnspentLift`]: `(value, path, roots, mask,
/// extended_seq)`.
///
/// `path` gives the value's class at each of the 32 depths, its QR path.
/// `roots` gives the class root witnessing each step of the path.
///
/// `elapsed` is the segment's member list, one per covered epoch; `value`
/// becomes the member at the bucket's epoch.
///
/// # Errors
///
/// Returns [`RankExceeded`] if the extended sequence does not fit `WalletRank`.
pub fn unspent_lift(
    (left, right): (StepLeft<UnspentLift>, StepRight<UnspentLift>),
    value: Tachygram,
    elapsed: &[Nullifier],
) -> Result<StepWitness<'static, UnspentLift>, RankExceeded> {
    let (_, epoch_start, ..) = left;
    let (epoch, _anchor_start, _anchor_next, discriminant, profile, _) = right;
    let elapsed_seq = NfSeqPoly::new(epoch_start, elapsed)?;
    let (path, roots) = discriminant.classify_path(value);
    Ok((
        value,
        path,
        roots,
        profile.depth_mask(),
        (elapsed_seq * NfSeqPoly::new(epoch, &[Nullifier::from(value)])?)?,
    ))
}

/// Prepare the witness for [`OutputBind`]: `(note, rcv)`.
#[must_use]
pub const fn output_bind(
    (_left, _right): (StepLeft<OutputBind>, StepRight<OutputBind>),
    note: Note,
    rcv: value::Trapdoor,
) -> StepWitness<'static, OutputBind> {
    (note, rcv)
}

/// Prepare the witness for [`SpendBind`]: `(rcv,)`.
#[must_use]
pub const fn spend_bind(
    (_left, _right): (StepLeft<SpendBind>, StepRight<SpendBind>),
    rcv: value::Trapdoor,
) -> StepWitness<'static, SpendBind> {
    (rcv,)
}

/// Prepare the witness for [`OutputAction`]: `(theta, anchor, action_set,
/// tachygram_set)`.
///
/// Reads the tachygram pair and `cv` off the bind header, derives `alpha`
/// from `theta` and `cm`, and derives the action from `cv` and `alpha`.
///
/// # Panics
///
/// Panics when `cv` or `alpha` yields an identity point, leaving the action
/// undigestible.
#[must_use]
pub fn output_action(
    (left, _right): (StepLeft<OutputAction>, StepRight<OutputAction>),
    theta: ActionEntropy,
    anchor: Anchor,
) -> StepWitness<'static, OutputAction> {
    let (cm, pad, cv) = left;
    let alpha = theta.randomizer::<effect::Output>(note::Commitment::from(Fp::from(cm)));

    let digest = ActionDigest::new(
        cv,
        private::ActionSigningKey::new(&alpha).derive_action_public(),
        (cm, pad),
    );

    (
        theta,
        anchor,
        ActionSetPoly::from(digest),
        TachygramSetPoly::from((cm, pad)),
    )
}

/// Prepare the witness for [`SpendAction`]: `(theta, pak, action_set,
/// tachygram_set)`.
///
/// Reads `cm`, the nullifier pair and `cv` off the bind header, derives
/// `alpha` from `theta` and `cm`, and derives the action from `cv` and `pak`
/// randomized by `alpha`.
///
/// # Panics
///
/// Panics when `cv` or `rk` is the identity, leaving the action undigestible.
#[must_use]
pub fn spend_action(
    (left, _right): (StepLeft<SpendAction>, StepRight<SpendAction>),
    theta: ActionEntropy,
    pak: ProofAuthorizingKey,
) -> StepWitness<'static, SpendAction> {
    let (cm, nf_current, nf_next, _anchor, _pk, cv) = left;
    let alpha = theta.randomizer::<effect::Spend>(cm);

    let digest = ActionDigest::new(
        cv,
        pak.ak.derive_action_public(&alpha),
        (Tachygram::from(nf_current), Tachygram::from(nf_next)),
    );

    (
        theta,
        pak,
        ActionSetPoly::from(digest),
        TachygramSetPoly::from((Tachygram::from(nf_current), Tachygram::from(nf_next))),
    )
}

/// Prepare the witness for [`TransactionMerge`]: `(action_set, tachygram_set)`.
#[must_use]
pub const fn transaction_merge(
    (_left, _right): (StepLeft<TransactionMerge>, StepRight<TransactionMerge>),
    action_set: ActionSetPoly,
    tachygram_set: TachygramSetPoly,
) -> StepWitness<'static, TransactionMerge> {
    (action_set, tachygram_set)
}

/// Prepare the witness for [`TransactionLift`]: `(action_set,)`.
#[must_use]
pub const fn transaction_lift(
    (_left, _right): (StepLeft<TransactionLift>, StepRight<TransactionLift>),
    action_set: ActionSetPoly,
) -> StepWitness<'static, TransactionLift> {
    (action_set,)
}

/// Prepare the witness for [`ActionMerge`]: `(action_set, tachygram_set)`.
#[must_use]
pub const fn action_merge(
    (_left, _right): (StepLeft<ActionMerge>, StepRight<ActionMerge>),
    action_set: ActionSetPoly,
    tachygram_set: TachygramSetPoly,
) -> StepWitness<'static, ActionMerge> {
    (action_set, tachygram_set)
}

/// Prepare the witness for [`TransactionUnmerge`]: `(action_set,
/// tachygram_set)`.
#[must_use]
pub const fn transaction_unmerge(
    (_left, _right): (StepLeft<TransactionUnmerge>, StepRight<TransactionUnmerge>),
    action_set: ActionSetPoly,
    tachygram_set: TachygramSetPoly,
) -> StepWitness<'static, TransactionUnmerge> {
    (action_set, tachygram_set)
}

/// Prepare the witness for [`FeeFuse`]: `(max_fee_note, fee,
/// (output_action_set, output_tachygram_set))`.
///
/// `action_digests` and `tachygrams` are the left `Actions` sets. Each fee
/// singleton set contains one element: the fee digest or the fee change note's
/// commitment `fee_change_commitment`. The output set polynomials represent the
/// unions.
///
/// # Panics
///
/// Panics if the max fee note's `rcm` is zero.
///
/// # Errors
///
/// Returns [`RankExceeded`] if either output set does not fit `WalletRank`.
pub fn fee_fuse(
    (_left, _right): (StepLeft<FeeFuse>, StepRight<FeeFuse>),
    max_fee_note: Note,
    fee: value::Positive,
    fee_change_commitment: Tachygram,
    action_digests: &BTreeSet<ActionDigest>,
    tachygrams: &BTreeSet<Tachygram>,
) -> Result<StepWitness<'static, FeeFuse>, RankExceeded> {
    let fee_digest = fee::Descriptor {
        cv_feemax: max_fee_note.cv_feemax(),
        v_fee: fee,
    }
    .digest(fee_change_commitment);

    let mut output_action_digests = action_digests.clone();
    output_action_digests.insert(fee_digest);
    let mut output_tachygrams = tachygrams.clone();
    output_tachygrams.insert(fee_change_commitment);

    Ok((
        max_fee_note,
        fee,
        (
            output_action_digests
                .into_iter()
                .collect::<Result<_, RankExceeded>>()?,
            output_tachygrams
                .into_iter()
                .collect::<Result<_, RankExceeded>>()?,
        ),
    ))
}

/// Prepare the witness for [`FeeSeed`]: `(max_fee_note, anchor,
/// fee_action_set, fee_tachygram_set)`.
///
/// # Panics
///
/// Panics if the max fee note's value is nonzero or its `rcm` is zero.
#[must_use]
pub fn fee_seed(
    (_left, _right): (StepLeft<FeeSeed>, StepRight<FeeSeed>),
    max_fee_note: Note,
    anchor: Anchor,
) -> StepWitness<'static, FeeSeed> {
    assert_eq!(
        u64::from(max_fee_note.value),
        0,
        "a fee seed's max fee note must have zero value"
    );
    let fee_change_note = Note {
        value: value::Positive::ZERO,
        ..max_fee_note
    };
    let fee_change_commitment = Tachygram::from(fee_change_note.commitment());
    let fee_digest = fee::Descriptor {
        cv_feemax: max_fee_note.cv_feemax(),
        v_fee: value::Positive::ZERO,
    }
    .digest(fee_change_commitment);
    (
        max_fee_note,
        anchor,
        ActionSetPoly::from(fee_digest),
        TachygramSetPoly::from(fee_change_commitment),
    )
}
