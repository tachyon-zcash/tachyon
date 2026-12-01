//! Stamps and anchors.

#![allow(clippy::module_name_repetitions, reason = "intentional names")]
#![allow(
    clippy::multiple_inherent_impl,
    clippy::same_name_method,
    reason = "todo: take read/write off StampState"
)]

extern crate alloc;

pub mod proof;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::ToString as _,
    vec,
    vec::Vec,
};
use core::error;

use corez::io::{self, Read, Write};
use derive_more::{Debug, Display, Error};
use polynomials::AggregatorRank;
use proof::{
    App, HEADER_SIZE, output,
    transaction::{
        ActionLift, ActionMerge, Actions, FeeFuse, FeeSeed, OutputAction, SpendAction, Transaction,
        TransactionLift, TransactionMerge, TransactionUnmerge,
    },
};
use ragu::{
    AcceleratedProver, Application, Rank, WalletRank,
    circuits::polynomials,
    pasta::Pasta,
    pcd::{
        ipa::IpaCycle,
        profile::{Aggregator, Profiled},
        serialization,
    },
    udon::{curve::Affine as _, field::Field as _},
};
use rand_core::CryptoRng;

use crate::{
    ActionSetPoly, AnchorSetPoly, Note, TachygramSetPoly, action,
    bridge_hash::bridge_hash,
    bundle::StateByte,
    digest::{blake2b, poseidon},
    effect,
    entropy::ActionEntropy,
    keys::{ProofAuthorizingKey, private},
    pasta::{self, EpAffine, EqAffine, Fp},
    primitives::{ActionDigest, ActionSetCommit, Anchor, Tachygram, TachygramSetCommit},
    serialization::{read_compactsize, write_compactsize},
    stamp::proof::{delegation, pool, spend, spendable},
    value, witness,
};

mod stamp_sealed {
    use super::{Aggregate, Compressed, Stamp, StateByte, Uncompressed};

    pub trait Sealed {
        fn state() -> StateByte
        where
            Self: Sized;
    }
    impl Sealed for Stamp<Uncompressed> {
        fn state() -> StateByte {
            StateByte::Stamped
        }
    }
    impl Sealed for Stamp<Compressed> {
        fn state() -> StateByte {
            StateByte::Stamped
        }
    }
    impl Sealed for Aggregate {
        fn state() -> StateByte {
            StateByte::Aggregated
        }
    }
    impl Sealed for () {
        fn state() -> StateByte {
            StateByte::Stripped
        }
    }
}

/// A bundle carries a [`Stamp`], or `()` when stripped. A stripped bundle's
/// proof is carried by an aggregate whose [`Stamp::adjuncts`] lists its txid.
pub trait StampState: stamp_sealed::Sealed {
    /// Number of other bundles this stamp lists.
    fn n_adjuncts(&self) -> usize {
        0
    }

    /// A stamp's `hStampTachyon`. See [`blake2b::stamp_digest`].
    ///
    /// A stripped stamp hashes an empty input.
    fn stamp_digest(&self) -> [u8; 32];

    /// The `tachyonBundleState` wire byte for this state.
    #[must_use]
    fn state_byte() -> StateByte
    where
        Self: Sized,
    {
        Self::state()
    }

    /// Read the stamp trailer from the consensus wire format.
    ///
    /// # Errors
    ///
    /// Returns an error if reading fails or the trailer is not a canonical
    /// encoding of this state.
    fn read<R: Read>(reader: &mut R) -> io::Result<Self>
    where
        Self: Sized;

    /// Write the stamp trailer in the consensus wire format.
    ///
    /// # Errors
    ///
    /// Returns an error if writing fails.
    fn write<W: Write>(&self, writer: &mut W) -> io::Result<()>
    where
        Self: Sized;
}

impl StampState for () {
    fn stamp_digest(&self) -> [u8; 32] {
        *blake2b::STAMP_DIGEST_EMPTY
    }

    fn read<R: Read>(_reader: &mut R) -> io::Result<Self> {
        Ok(())
    }

    fn write<W: Write>(&self, _writer: &mut W) -> io::Result<()> {
        Ok(())
    }
}

mod sealed {
    use super::{Aggregator, AggregatorRank, HEADER_SIZE, Pasta, Profiled};

    pub trait Sealed {}
    impl Sealed for super::Uncompressed {}
    impl Sealed for super::Compressed {}
    impl Sealed for ragu::Proof<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank> {}
    impl Sealed for ragu::CompressedProof<Profiled<Pasta, Aggregator<HEADER_SIZE>>> {}
}

/// The Ragu proof a [`Stamp`] carries.
///
/// A wallet proves under the standard profile: [`Uncompressed`] while it
/// works on a stamp, [`Compressed`] once it publishes one. An aggregator
/// decompresses a publication into `ragu::Proof<Profiled<Pasta,
/// Aggregator<HEADER_SIZE>>, AggregatorRank>` and compresses its result into
/// `ragu::CompressedProof<Profiled<Pasta, Aggregator<HEADER_SIZE>>>`.
pub trait Proof: sealed::Sealed {
    /// The cycle whose application verifies this proof.
    type Cycle: pasta::Cycle;

    /// The rank of the application that verifies this proof.
    type Rank: Rank;

    /// The exact proof-encoding length that [`Stamp::read`] takes and
    /// [`Stamp::write`] requires. Consensus fixes the proof state at every
    /// point, so the wire carries no length.
    fn encoded_len() -> usize;

    /// The proof's Ragu encoding.
    ///
    /// # Errors
    ///
    /// Returns [`serialization::Error`] if the proof has no encoding.
    fn to_bytes(&self) -> Result<Vec<u8>, serialization::Error<'static>>;

    /// Decode a proof from its Ragu encoding.
    ///
    /// # Errors
    ///
    /// Returns [`serialization::Error`] if the bytes do not encode this
    /// proof type.
    fn from_bytes(bytes: &[u8]) -> Result<Self, serialization::Error<'_>>
    where
        Self: Sized;

    /// Verify both output sets and the stamp's anchor.
    ///
    /// # Errors
    ///
    /// A commitment mismatch or a negative verification result gives
    /// `Ok(false)`. Ragu errors propagate, including an invalid witness
    /// encountered while compressing an uncompressed proof for verification.
    fn verify<RNG: CryptoRng>(
        &self,
        rng: &mut RNG,
        app: &Application<'_, Self::Cycle, Self::Rank, HEADER_SIZE, AcceleratedProver>,
        header: (ActionSetCommit, TachygramSetCommit, Anchor),
    ) -> Result<bool, ragu::Error>;
}

impl<C, R: Rank> Proof for ragu::Proof<C, R>
where
    Self: sealed::Sealed,
    C: pasta::Cycle<HostCurve = EqAffine, NestedCurve = EpAffine> + IpaCycle,
{
    type Cycle = C;
    type Rank = R;

    fn encoded_len() -> usize {
        Self::encoded_len()
    }

    fn to_bytes(&self) -> Result<Vec<u8>, serialization::Error<'static>> {
        self.to_bytes()
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, serialization::Error<'_>> {
        Self::from_bytes(bytes)
    }

    fn verify<RNG: CryptoRng>(
        &self,
        rng: &mut RNG,
        app: &Application<'_, C, R, HEADER_SIZE, AcceleratedProver>,
        header: (ActionSetCommit, TachygramSetCommit, Anchor),
    ) -> Result<bool, ragu::Error> {
        let bridge = bridge_hash(header.1.into()).into();
        let pcd = self.clone().carry::<Transaction>((bridge, header.2));
        let [action_slot, tachygram_slot] = pcd.commitments();
        if action_slot != EqAffine::from(header.0) || tachygram_slot != EqAffine::from(header.1) {
            return Ok(false);
        }
        let compressed = app.compress(&pcd, rng)?;
        app.verify_compressed(&compressed)
    }
}

impl Proof for Compressed {
    type Cycle = Pasta;
    type Rank = WalletRank;

    fn encoded_len() -> usize {
        Self::encoded_len::<WalletRank>()
    }

    fn to_bytes(&self) -> Result<Vec<u8>, serialization::Error<'static>> {
        self.to_bytes()
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, serialization::Error<'_>> {
        Self::from_bytes(bytes)
    }

    fn verify<RNG: CryptoRng>(
        &self,
        _rng: &mut RNG,
        app: &App<'_>,
        header: (ActionSetCommit, TachygramSetCommit, Anchor),
    ) -> Result<bool, ragu::Error> {
        verified_transaction(app, self, header)
    }
}

impl Proof for ragu::CompressedProof<Profiled<Pasta, Aggregator<HEADER_SIZE>>> {
    type Cycle = Profiled<Pasta, Aggregator<HEADER_SIZE>>;
    type Rank = AggregatorRank;

    fn encoded_len() -> usize {
        Self::encoded_len::<AggregatorRank>()
    }

    fn to_bytes(&self) -> Result<Vec<u8>, serialization::Error<'static>> {
        self.to_bytes()
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, serialization::Error<'_>> {
        Self::from_bytes(bytes)
    }

    fn verify<RNG: CryptoRng>(
        &self,
        _rng: &mut RNG,
        app: &Application<'_, Self::Cycle, AggregatorRank, HEADER_SIZE, AcceleratedProver>,
        header: (ActionSetCommit, TachygramSetCommit, Anchor),
    ) -> Result<bool, ragu::Error> {
        verified_transaction(app, self, header)
    }
}

/// Whether `proof` commits to both transaction sets and verifies under its
/// application for the header the trailer determines.
fn verified_transaction<C, R: Rank>(
    app: &Application<'_, C, R, HEADER_SIZE, AcceleratedProver>,
    proof: &ragu::CompressedProof<C>,
    (actions, tachygrams, anchor): (ActionSetCommit, TachygramSetCommit, Anchor),
) -> Result<bool, ragu::Error>
where
    C: IpaCycle + pasta::Cycle<HostCurve = EqAffine, NestedCurve = EpAffine>,
{
    if proof.online_commitments() != [actions.into(), tachygrams.into()] {
        return Ok(false);
    }
    let bridge = bridge_hash(tachygrams.into()).into();
    app.verify_compressed(&proof.clone().carry::<Transaction>((bridge, anchor)))
}

/// The compressed wallet publication, covering only its carrying bundle.
pub type Autonome = Stamp<Compressed>;

/// An aggregator publication, listing the other transactions it covers.
pub type Aggregate =
    Stamp<ragu::CompressedProof<Profiled<Pasta, Aggregator<HEADER_SIZE>>>, BTreeSet<[u8; 32]>>;

impl<P: Proof<Cycle = Pasta>> StampState for Stamp<P>
where
    Self: stamp_sealed::Sealed,
{
    fn stamp_digest(&self) -> [u8; 32] {
        #[expect(
            clippy::expect_used,
            reason = "a proved or decoded stamp proof is encodable"
        )]
        let proof = self.proof.to_bytes().expect("stamp proof is encodable");

        blake2b::stamp_digest(
            [],
            &blake2b::stamp_proof_digest(
                self.anchor.0.to_bytes(),
                self.tachygram_set.as_ref().to_bytes(),
                proof.as_ref(),
            ),
        )
    }

    fn read<R: Read>(reader: &mut R) -> io::Result<Self> {
        Self::read(reader)
    }

    fn write<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.write(writer)
    }
}

impl<P: Proof<Cycle = Pasta>> Stamp<P> {
    /// Read the wallet stamp trailer at the proof type's fixed frame length.
    ///
    /// # Errors
    /// Returns an error for truncated or invalid fields or proof bytes.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let anchor = Anchor::read(&mut reader)?;
        let tachygram_set = TachygramSetCommit::read(&mut reader)?;
        let mut bytes = vec![0; P::encoded_len()];
        reader.read_exact(&mut bytes)?;
        let proof = P::from_bytes(&bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        Ok(Self {
            anchor,
            tachygram_set,
            adjuncts: (),
            proof: Box::new(proof),
        })
    }

    /// Write the wallet stamp trailer at the proof type's fixed frame length.
    ///
    /// # Errors
    /// Returns an error if writing fails or the proof is not encodable at that
    /// length.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.anchor.write(&mut writer)?;
        self.tachygram_set.write(&mut writer)?;
        let proof = self
            .proof
            .to_bytes()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        if proof.len() != P::encoded_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected proof length",
            ));
        }
        writer.write_all(&proof)
    }
}

impl StampState for Aggregate {
    fn n_adjuncts(&self) -> usize {
        self.adjuncts.len()
    }

    fn stamp_digest(&self) -> [u8; 32] {
        #[expect(
            clippy::expect_used,
            reason = "a proved or decoded stamp proof is encodable"
        )]
        let proof = self.proof.to_bytes().expect("stamp proof is encodable");
        blake2b::stamp_digest(
            &self.adjuncts,
            &blake2b::stamp_proof_digest(
                self.anchor.0.to_bytes(),
                self.tachygram_set.as_ref().to_bytes(),
                &proof,
            ),
        )
    }

    fn read<R: Read>(reader: &mut R) -> io::Result<Self> {
        Self::read(reader)
    }

    fn write<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.write(writer)
    }
}

impl<P: Proof> Stamp<P, BTreeSet<[u8; 32]>>
where
    Self: stamp_sealed::Sealed,
{
    /// Read an aggregate trailer, including its strictly ascending adjunct
    /// list.
    ///
    /// # Errors
    /// Returns an error if the input is truncated, invalid, or lists too many
    /// adjuncts.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let anchor = Anchor::read(&mut reader)?;
        let tachygram_set = TachygramSetCommit::read(&mut reader)?;

        let adjuncts = {
            let n_adjuncts = usize::try_from(read_compactsize(&mut reader)?)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            // Each adjunct and the carrying bundle hold at least a fee change.
            if n_adjuncts > WalletRank::num_coeffs() - 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many adjuncts",
                ));
            }
            let mut adjuncts = BTreeSet::new();
            for _ in 0..n_adjuncts {
                let mut txid = [0u8; 32];
                reader.read_exact(&mut txid)?;
                if adjuncts.last().is_some_and(|last| *last >= txid) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "adjunct txids are not strictly ascending",
                    ));
                }
                adjuncts.insert(txid);
            }
            adjuncts
        };

        let proof = {
            let mut bytes = vec![0u8; P::encoded_len()];
            reader.read_exact(&mut bytes)?;
            P::from_bytes(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?
        };

        Ok(Self {
            anchor,
            tachygram_set,
            adjuncts,
            proof: Box::new(proof),
        })
    }

    /// Write an aggregate trailer, including its adjunct count and txids.
    ///
    /// # Errors
    /// Returns an error if writing fails or the proof has no fixed-length
    /// encoding.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.anchor.write(&mut writer)?;
        self.tachygram_set.write(&mut writer)?;
        write_compactsize(
            &mut writer,
            u64::try_from(self.adjuncts.len()).map_err(|_err| {
                io::Error::new(io::ErrorKind::InvalidData, "adjunct count exceeds u64")
            })?,
        )?;
        for txid in &self.adjuncts {
            writer.write_all(txid)?;
        }
        let proof = self
            .proof
            .to_bytes()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        if proof.len() != P::encoded_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected proof length",
            ));
        }
        writer.write_all(&proof)
    }
}

/// Everything needed to produce a [`Stamp`].
///
/// The statement includes each action's descriptor and tachygram pair, the fee
/// descriptor, and the `anchor`. The planned witnesses are each action's
/// `theta` and `rcv`, each output's `note`, and the max fee note with the `fee`
/// it pays and the derived fee change note. A spend's note comes from its
/// [`delegation::NoteSecret`] PCD at [`Self::prove`].
///
/// Construct via [`Plan::new`] or via
/// [`Plan::stamp_plan`](crate::bundle::Plan::stamp_plan) for the typed
/// single-party path.
#[derive(Clone, Debug)]
pub struct Plan {
    spends: Vec<(action::Descriptor, ActionEntropy, value::Trapdoor)>,
    outputs: Vec<(action::Descriptor, ActionEntropy, Note, value::Trapdoor)>,
    anchor: Anchor,
    max_fee_note: Note,
    fee: value::Positive,
    fee_change_note: Note,
}

impl Plan {
    /// Create a stamp plan from paired action descriptors and witnesses, the
    /// max fee note and the fee. Derives and stores the fee change note.
    ///
    /// # Panics
    ///
    /// Panics if the fee exceeds the max fee note's value.
    #[must_use]
    pub fn new(
        spends: Vec<(action::Descriptor, ActionEntropy, value::Trapdoor)>,
        outputs: Vec<(action::Descriptor, ActionEntropy, Note, value::Trapdoor)>,
        anchor: Anchor,
        max_fee_note: Note,
        fee: value::Positive,
    ) -> Self {
        #[expect(clippy::expect_used, reason = "the fee must not exceed the maximum")]
        let fee_change_note = Note {
            value: value::Positive::try_from(i128::from(max_fee_note.value) - i128::from(fee))
                .expect("fee should not exceed max fee"),
            ..max_fee_note
        };
        Self {
            spends,
            outputs,
            anchor,
            max_fee_note,
            fee,
            fee_change_note,
        }
    }

    /// Prove a single [`Stamp`] for this plan.
    ///
    /// Returns the stamp, a descriptor-keyed map of tachygram pairs,
    /// the fee change, and the fee. Each pair has the smaller tachygram first.
    /// Successful construction does not guarantee that the stamp verifies.
    ///
    /// `spend_pcds` pairs with the planned spends by position. For each
    /// **spend**, [`spend::SpendBind`] derives the live nullifier pair and
    /// [`Stamp::prove_spend`] proves the action at the spendable's
    /// anchor. If that anchor differs from the plan's anchor, the spend comes
    /// with a list of [`AnchorSpan`](pool::AnchorSpan)s and their members
    /// polynomials. [`ActionLift`] moves the spend's actions along each span in
    /// order. The first span must contain the spendable's anchor, each later
    /// span must contain the previous span's `anchor_end`, and the last span
    /// must end at the plan's anchor. For each **output**,
    /// [`Stamp::prove_output`] proves the action at the plan's anchor.
    ///
    /// The planned actions are recursively merged via [`ActionMerge`] into a
    /// single proof, whose coverage is the planned descriptors. [`FeeFuse`]
    /// then applies the fee, or [`FeeSeed`] proves it for a plan with no
    /// actions. The resulting stamp lists no adjuncts and is not rerandomized
    /// (see [`Stamp`]). The fee step takes the max fee note as private input,
    /// so even when not rerandomized, the proof does not carry it.
    ///
    /// # Errors
    ///
    /// - [`ProveError::MissingPcd`] if the spend PCDs do not match the planned
    ///   spends, or a spend does not reach the plan's anchor.
    /// - [`ProveError::ProofFailed`] if Ragu cannot construct the proof.
    ///
    /// # Panics
    ///
    /// Panics if the max fee note's `rcm` is zero, or if the plan has no
    /// actions and the max fee note's value is nonzero.
    #[expect(
        clippy::type_complexity,
        reason = "each spend's secret, spendable and spans; the stamp and its authorization data"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "proves, lifts and merges every planned action"
    )]
    pub fn prove<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &App<'_>,
        pak: &ProofAuthorizingKey,
        spend_pcds: Vec<(
            ragu::Pcd<Pasta, WalletRank, delegation::NoteSecret>,
            ragu::Pcd<Pasta, WalletRank, spendable::NoteSpendable>,
            Vec<ragu::Pcd<Pasta, WalletRank, pool::AnchorSpan>>,
        )>,
    ) -> Result<
        (
            Stamp<Uncompressed>,
            BTreeMap<action::Descriptor, (Tachygram, Tachygram)>,
            Tachygram,
            value::Positive,
        ),
        ProveError,
    > {
        let change = Tachygram::from(self.fee_change_note.commitment());

        // Each entry pairs leaf stamp components with the descriptor of its
        // covered action; merges concatenate both.
        let mut entries = Vec::with_capacity(self.spends.len() + self.outputs.len());

        if self.spends.len() != spend_pcds.len() {
            return Err(ProveError::MissingPcd(
                format!(
                    "cannot prove {} spend actions with {} spendbind inputs",
                    self.spends.len(),
                    spend_pcds.len(),
                )
                .into(),
            ));
        }

        for (index, ((desc, theta, rcv), (secret_pcd, spendable_pcd, spans))) in
            self.spends.into_iter().zip(spend_pcds).enumerate()
        {
            let reached = spans
                .last()
                .map_or_else(|| spendable_pcd.data().2, |last| last.data().1);
            if reached != self.anchor {
                return Err(ProveError::MissingPcd(
                    format!("spend {index} does not reach the plan's anchor").into(),
                ));
            }

            // SpendBind: derive the live pair from the note's master key and
            // commit the note's value.
            let (bind_pcd, ()) = app
                .fuse(
                    rng,
                    spend::SpendBind,
                    witness::spend_bind((*spendable_pcd.data(), *secret_pcd.data()), rcv),
                    spendable_pcd,
                    secret_pcd,
                )
                .map_err(ProveError::ProofFailed)?;

            let (digests, tachygrams, spend_anchor, spend_proof, pair) =
                Stamp::prove_spend(rng, app, theta, bind_pcd, *pak)
                    .map_err(ProveError::ProofFailed)?;
            let mut stamp_pcd = spend_proof.carry::<Actions>(spend_anchor);
            for span in spans {
                stamp_pcd = app
                    .fuse(rng, ActionLift, (), stamp_pcd, span)
                    .map_err(ProveError::ProofFailed)?
                    .0;
            }

            let (proof, anchor) = stamp_pcd.into_parts();
            entries.push((
                BTreeMap::from([(desc, pair)]),
                digests,
                tachygrams,
                anchor,
                Box::new(proof),
            ));
        }

        for (desc, theta, note, rcv) in self.outputs {
            let (digests, tachygrams, anchor, proof, pair) =
                Stamp::prove_output(rng, app, theta, rcv, note, self.anchor)
                    .map_err(ProveError::ProofFailed)?;
            entries.push((
                BTreeMap::from([(desc, pair)]),
                digests,
                tachygrams,
                anchor,
                proof,
            ));
        }

        let (pcd, descriptors, mut tachygrams) = match entries
            .into_iter()
            .map(Ok)
            .reduce(|acc, next| {
                let (left_desc, left_digests, left_tachygrams, left_anchor, left_proof) = acc?;
                let (right_desc, right_digests, right_tachygrams, right_anchor, right_proof) =
                    next?;

                let left_pcd = left_proof.carry::<Actions>(left_anchor);
                let right_pcd = right_proof.carry::<Actions>(right_anchor);

                let merged_digests: BTreeSet<ActionDigest> =
                    left_digests.union(&right_digests).copied().collect();
                let merged_tachygrams: BTreeSet<Tachygram> =
                    left_tachygrams.union(&right_tachygrams).copied().collect();

                let (pcd, ()) = app
                    .fuse(
                        rng,
                        ActionMerge,
                        witness::action_merge(
                            (*left_pcd.data(), *right_pcd.data()),
                            ActionSetPoly::from_iter(merged_digests.clone()),
                            TachygramSetPoly::from_iter(merged_tachygrams.clone()),
                        ),
                        left_pcd,
                        right_pcd,
                    )
                    .map_err(ProveError::ProofFailed)?;

                let merged_descs = left_desc.into_iter().chain(right_desc).collect();

                Ok((
                    merged_descs,
                    merged_digests,
                    merged_tachygrams,
                    *pcd.data(),
                    Box::new(pcd.proof().clone()),
                ))
            })
            .transpose()?
        {
            None => {
                let (pcd, ()) = app
                    .seed(
                        rng,
                        FeeSeed,
                        witness::fee_seed(((), ()), self.max_fee_note, self.anchor),
                    )
                    .map_err(ProveError::ProofFailed)?;
                (pcd, BTreeMap::new(), BTreeSet::new())
            },
            Some((descriptors, digests, tachygrams, anchor, merged_proof)) => {
                let (pcd, ()) = app
                    .fuse(
                        rng,
                        FeeFuse,
                        witness::fee_fuse(
                            (anchor, ()),
                            self.max_fee_note,
                            self.fee,
                            &digests,
                            &tachygrams,
                        ),
                        merged_proof.carry::<Actions>(anchor),
                        app.bootstrap_proof().clone().carry::<()>(()),
                    )
                    .map_err(ProveError::ProofFailed)?;
                (pcd, descriptors, tachygrams)
            },
        };

        let (proof, (_, anchor)) = pcd.into_parts();
        tachygrams.insert(change);
        let tachygram_set = tachygrams
            .iter()
            .copied()
            .collect::<TachygramSetPoly>()
            .commit();
        Ok((
            Stamp {
                anchor,
                tachygram_set,
                adjuncts: (),
                proof: Box::new(proof),
            },
            descriptors,
            change,
            self.fee,
        ))
    }
}

/// Errors that can occur while proving a stamp.
#[derive(Debug, Display, Error)]
#[non_exhaustive]
pub enum ProveError {
    /// Missing PCD inputs for the operation.
    #[display("missing pcd inputs: {_0}")]
    MissingPcd(Box<dyn error::Error + Send + Sync + 'static>),
    /// Proof construction failed; carries the underlying Ragu error.
    #[display("proof failed: {_0}")]
    ProofFailed(ragu::Error),
}

/// An uncompressed Ragu proof.
pub type Uncompressed = ragu::Proof<Pasta, WalletRank>;

/// A compressed Ragu proof.
pub type Compressed = ragu::CompressedProof<Pasta>;

/// A stamp carrying an anchor, a tachygram set commitment, and a proof.
///
/// The stamp does not store the PCD header: the verifier reconstructs
/// `(tachygram_bridge, anchor)` from the trailer and checks both output
/// commitments against the claimed action digests and [`Self::tachygram_set`].
///
/// Wallets prove and lift [`Uncompressed`] proofs, then rerandomize one and
/// publish it with [`Self::compress`] as a [`Compressed`] proof. An aggregator
/// decompresses a publication with [`Stamp::decompress`] into a proof under
/// the aggregator profile. Lifting, merging, unmerging, rerandomizing and
/// compressing are the same operations under either profile. Stamps in all
/// four forms can be verified. Both profiles publish compressed proofs on the
/// wire; only wallet publications can be decompressed.
///
/// Verify every received stamp before extending it. Draw randomness for every
/// proving call from an unpredictable source.
///
/// A full (uncompressed) proof that has not been rerandomized shows the header
/// of each proof its last step consumed, which steps made those proofs, and the
/// input proofs' commitments and challenges that link it to them. An action
/// proof's header is its anchor, a transaction proof's is its tachygram set's
/// bridge hash and its anchor, and a span proof's is its start anchor and end
/// anchor. Challenges are random values derived from the input proofs, which a
/// reader holding those proofs can recompute and match. A stamp's last step
/// consumes only action, transaction and span proofs, so these headers carry
/// no note openings or keys.
///
/// Nothing in this crate rerandomizes on the caller's behalf: proving, lifting,
/// merging, unmerging and compressing do not. A caller publishing a stamp or
/// handing a full proof to someone else rerandomizes it first with
/// [`Stamp::rerandomize`]. A stamp that was not rerandomized verifies like any
/// other, so nothing catches the omission; only privacy is lost, for example a
/// reader can link the stamp to a stamp they saw before it was merged or
/// lifted.
#[derive(Clone, Debug)]
pub struct Stamp<P: Proof, A = ()> {
    /// The historic pool state for which this stamp is valid.
    pub anchor: Anchor,

    /// The commitment to the covered bundles' tachygrams.
    pub tachygram_set: TachygramSetCommit,

    /// The txids of the other transactions whose bundles an aggregate covers.
    /// Wallet stamps have no list. An aggregate never lists its host.
    ///
    /// [`Self::merge`] and [`Self::unmerge`] write the list. Neither the stamp
    /// proof nor a signature binds it; it enters only `hStampTachyon`.
    pub adjuncts: A,

    /// The stamp's Ragu proof.
    #[debug(skip)]
    pub proof: Box<P>,
}

impl Stamp<Uncompressed> {
    /// Proves a single output action, returning `(digests, tachygrams,
    /// anchor, proof, pair)`. The proof is not rerandomized.
    ///
    /// [`output::OutputBind`] settles the tachygram pair, then [`OutputAction`]
    /// derives `alpha` from `theta` and the bound `cm`, proves the action over
    /// the pair, and enforces the tachygram set. Both tachygrams
    /// are returned for publication in the bundle's authorization data.
    /// `digests` holds the proved action's digest.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if a proof-system step fails.
    #[expect(
        clippy::type_complexity,
        reason = "the digests, tachygrams, anchor and proof of one stamp"
    )]
    fn prove_output<RNG: CryptoRng>(
        rng: &mut RNG,
        app: &App<'_>,
        theta: ActionEntropy,
        rcv: value::Trapdoor,
        note: Note,
        anchor: Anchor,
    ) -> Result<
        (
            BTreeSet<ActionDigest>,
            BTreeSet<Tachygram>,
            Anchor,
            Box<Uncompressed>,
            (Tachygram, Tachygram),
        ),
        ragu::Error,
    > {
        let (bind_pcd, ()) = app.seed(
            rng,
            output::OutputBind,
            witness::output_bind(((), ()), note, rcv),
        )?;
        let (cm, pad, cv) = *bind_pcd.data();
        let pair = (cm.min(pad), cm.max(pad));
        let alpha = theta.randomizer::<effect::Output>(note.commitment());
        let rk = private::ActionSigningKey::new(&alpha).derive_action_public();
        // The successful bind step establishes a non-identity cv; an identity
        // rk would require finding a preimage of the randomizer hash.
        let digest = ActionDigest::from(poseidon::action_digest(
            EpAffine::from(cv),
            EpAffine::from(rk),
            (Fp::from(pair.0), Fp::from(pair.1)),
        ));
        let tachygrams = BTreeSet::from_iter([cm, pad]);

        let (pcd, ()) = app.fuse(
            rng,
            OutputAction,
            witness::output_action((*bind_pcd.data(), ()), theta, anchor),
            bind_pcd,
            app.bootstrap_proof().clone().carry::<()>(()),
        )?;

        Ok((
            BTreeSet::from_iter([digest]),
            tachygrams,
            anchor,
            Box::new(pcd.proof().clone()),
            pair,
        ))
    }

    /// Proves a single spend action from a bound
    /// [`SpendHeader`](spend::SpendHeader) PCD, returning `(digests,
    /// tachygrams, anchor, proof, pair)`. The proof is not rerandomized.
    ///
    /// The nullifier pair `{nf_current, nf_next}` published for data
    /// availability and the value commitment `cv` are read straight off the
    /// bind header (both derived at [`SpendBind`](spend::SpendBind)).
    /// [`SpendAction`] derives `alpha` from `theta` and the bound `cm`, proves
    /// the action `(cv, rk, pair)`, and enforces the tachygram set over the
    /// pair. The spend's `anchor` is taken as the stamp's anchor; chain
    /// validation lives inside the spendable lineage. `digests` holds the
    /// proved action's digest.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if a proof-system step fails.
    #[expect(
        clippy::type_complexity,
        reason = "the digests, tachygrams, anchor and proof of one stamp"
    )]
    fn prove_spend<RNG: CryptoRng>(
        rng: &mut RNG,
        app: &App<'_>,
        theta: ActionEntropy,
        bind_pcd: ragu::Pcd<Pasta, WalletRank, spend::SpendHeader>,
        pak: ProofAuthorizingKey,
    ) -> Result<
        (
            BTreeSet<ActionDigest>,
            BTreeSet<Tachygram>,
            Anchor,
            Box<Uncompressed>,
            (Tachygram, Tachygram),
        ),
        ragu::Error,
    > {
        let (cm, nf_current, nf_next, anchor, _pk, cv) = *bind_pcd.data();
        let alpha = theta.randomizer::<effect::Spend>(cm);
        let (tg_current, tg_next) = (Tachygram::from(nf_current), Tachygram::from(nf_next));
        let pair = (tg_current.min(tg_next), tg_current.max(tg_next));
        let rk = pak.ak.derive_action_public(&alpha);
        // The successful bind step establishes a non-identity cv; an identity
        // rk would require finding a preimage of the randomizer hash.
        let digest = ActionDigest::from(poseidon::action_digest(
            EpAffine::from(cv),
            EpAffine::from(rk),
            (Fp::from(pair.0), Fp::from(pair.1)),
        ));

        let tachygrams = BTreeSet::from_iter([tg_current, tg_next]);

        let (pcd, ()) = app.fuse(
            rng,
            SpendAction,
            witness::spend_action((*bind_pcd.data(), ()), theta, pak),
            bind_pcd,
            app.bootstrap_proof().clone().carry::<()>(()),
        )?;

        Ok((
            BTreeSet::from_iter([digest]),
            tachygrams,
            anchor,
            Box::new(pcd.proof().clone()),
            pair,
        ))
    }
}

impl<C, R: Rank, A> Stamp<ragu::Proof<C, R>, A>
where
    C: pasta::Cycle<HostCurve = EqAffine, NestedCurve = EpAffine> + IpaCycle,
    ragu::Proof<C, R>: Proof,
    ragu::CompressedProof<C>: Proof,
{
    /// The stamp's proof with its `Transaction` header: the bridge hash of
    /// [`Self::tachygram_set`] and [`Self::anchor`].
    fn transaction(self) -> (ragu::Pcd<C, R, Transaction>, A) {
        let bridge = bridge_hash(self.tachygram_set.into()).into();
        (
            self.proof.carry::<Transaction>((bridge, self.anchor)),
            self.adjuncts,
        )
    }

    /// The stamp a transaction proof makes, with its anchor and tachygram set
    /// read from the proof.
    fn from_transaction(pcd: ragu::Pcd<C, R, Transaction>, adjuncts: A) -> Self {
        let [_, tachygrams] = pcd.commitments();
        let (proof, (_, anchor)) = pcd.into_parts();
        Self {
            anchor,
            tachygram_set: TachygramSetCommit::from(tachygrams),
            adjuncts,
            proof: Box::new(proof),
        }
    }

    /// Advances the stamp's anchor along `spans`, without rerandomizing it.
    ///
    /// The first span must contain the stamp's anchor, and each later span
    /// must contain the previous span's end anchor. A span contains its start
    /// anchor and its member anchors. This method leaves the membership check
    /// to the proof: a lift from outside a span produces a proof that does not
    /// verify. Empty `spans` leave the stamp unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if a proof-system operation fails.
    pub fn lift<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &Application<'_, C, R, HEADER_SIZE, AcceleratedProver>,
        spans: Vec<ragu::Pcd<C, R, pool::AnchorSpan>>,
    ) -> Result<Self, ragu::Error> {
        if spans.is_empty() {
            return Ok(self);
        }
        let (mut pcd, adjuncts) = self.transaction();
        let actions = ActionSetPoly::SLOT.read(&pcd);
        for span in spans {
            let witness = witness::transaction_lift((*pcd.data(), *span.data()), actions.clone());
            (pcd, ()) = app.fuse(rng, TransactionLift, witness, pcd, span)?;
        }
        Ok(Self::from_transaction(pcd, adjuncts))
    }
}

impl<C, R: Rank> Stamp<ragu::Proof<C, R>, BTreeSet<[u8; 32]>>
where
    C: pasta::Cycle<HostCurve = EqAffine, NestedCurve = EpAffine> + IpaCycle,
    ragu::Proof<C, R>: Proof,
    ragu::CompressedProof<C>: Proof,
{
    /// Merges `right` into this stamp, without rerandomizing it.
    ///
    /// The merged stamp covers both stamps' action digests and tachygrams, as
    /// multisets: a root both cover appears twice. It lists both stamps'
    /// adjuncts and `right_txid`, the txid of the one transaction `right`
    /// covers without listing, which the caller takes from that transaction's
    /// plan or from the published transaction.
    ///
    /// The caller ensures both stamps are at the same anchor and share no
    /// tachygram, and that `right_txid` is right. This method checks none of
    /// these. Stamps at different anchors violate the step's anchor equation,
    /// so the merged stamp does not verify. Stamps that share a tachygram merge
    /// into a stamp that verifies against the repeated root but that coverage
    /// verification rejects. A wrong txid yields an aggregate that consensus
    /// rejects, because its list omits a transaction it covers and can name one
    /// it does not.
    ///
    /// A quotient that has no transaction it covers without listing is not a
    /// valid right stamp; see [`Self::unmerge`].
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if a proof-system operation fails.
    ///
    /// # Panics
    ///
    /// Panics if the merged action digests or tachygrams do not fit one set
    /// polynomial.
    pub fn merge<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &Application<'_, C, R, HEADER_SIZE, AcceleratedProver>,
        right: Self,
        right_txid: [u8; 32],
    ) -> Result<Self, ragu::Error> {
        let (left_pcd, mut adjuncts) = self.transaction();
        let (right_pcd, right_adjuncts) = right.transaction();
        let actions = ActionSetPoly::SLOT.read(&left_pcd) * ActionSetPoly::SLOT.read(&right_pcd);
        let tachygrams =
            TachygramSetPoly::SLOT.read(&left_pcd) * TachygramSetPoly::SLOT.read(&right_pcd);

        let (pcd, ()) = app.fuse(
            rng,
            TransactionMerge,
            witness::transaction_merge((*left_pcd.data(), *right_pcd.data()), actions, tachygrams),
            left_pcd,
            right_pcd,
        )?;

        adjuncts.extend(right_adjuncts);
        adjuncts.insert(right_txid);
        Ok(Self::from_transaction(pcd, adjuncts))
    }

    /// Divides this stamp by `divisor`, without rerandomizing the quotient.
    ///
    /// The quotient covers this stamp's action digests and tachygrams less the
    /// divisor's, one occurrence per divisor occurrence. It lists this stamp's
    /// adjuncts less the divisor's adjuncts and `divisor_txid`, the txid of
    /// the one transaction the divisor covers without listing. A divisor this
    /// stamp does not list is not rejected.
    ///
    /// The caller ensures the divisor is at the same anchor. This method does
    /// not check it; a divisor at another anchor violates the step's anchor
    /// equation, so the quotient does not verify.
    ///
    /// A quotient whose divisor removed the bundle that carried the dividend
    /// covers only the transactions it lists. It has no transaction it covers
    /// without listing, so no `divisor_txid` is correct for it, and it is not
    /// a valid divisor. This method accepts it, and the result can list a
    /// transaction it does not cover or omit one it does, which consensus
    /// rejects.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if a proof-system operation fails.
    ///
    /// # Panics
    ///
    /// Panics if the divisor's set polynomials are not monic; a verified
    /// stamp's always are.
    pub fn unmerge<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &Application<'_, C, R, HEADER_SIZE, AcceleratedProver>,
        divisor: Self,
        divisor_txid: [u8; 32],
    ) -> Result<Self, ragu::Error> {
        let (dividend_pcd, adjuncts) = self.transaction();
        let (divisor_pcd, divisor_adjuncts) = divisor.transaction();
        let actions =
            ActionSetPoly::SLOT.read(&dividend_pcd) / ActionSetPoly::SLOT.read(&divisor_pcd);
        let tachygrams =
            TachygramSetPoly::SLOT.read(&dividend_pcd) / TachygramSetPoly::SLOT.read(&divisor_pcd);

        let (pcd, ()) = app.fuse(
            rng,
            TransactionUnmerge,
            witness::transaction_unmerge(
                (*dividend_pcd.data(), *divisor_pcd.data()),
                actions,
                tachygrams,
            ),
            dividend_pcd,
            divisor_pcd,
        )?;

        Ok(Self::from_transaction(
            pcd,
            adjuncts
                .difference(&divisor_adjuncts)
                .copied()
                .filter(|txid| *txid != divisor_txid)
                .collect(),
        ))
    }
}

impl<C, R: Rank, A> Stamp<ragu::Proof<C, R>, A>
where
    C: pasta::Cycle<HostCurve = EqAffine, NestedCurve = EpAffine> + IpaCycle,
    ragu::Proof<C, R>: Proof,
    ragu::CompressedProof<C>: Proof,
{
    /// Rerandomizes the stamp's full proof with fresh randomness.
    ///
    /// Afterwards the proof no longer shows the headers of the proofs its last
    /// step consumed; Ragu intends, without a proof, that it can no longer be
    /// matched to them. Ragu claims this for standard-profile proofs, not for
    /// aggregator proofs. The stamp's own header and its action and tachygram
    /// set polynomials stay visible: rerandomizing does not hide them. For a
    /// standard-profile stamp, call this before compressing it for publication
    /// or handing its full proof to someone else.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if the proof system fails.
    pub fn rerandomize<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &Application<'_, C, R, HEADER_SIZE, AcceleratedProver>,
    ) -> Result<Self, ragu::Error> {
        let (pcd, adjuncts) = self.transaction();
        Ok(Self::from_transaction(app.rerandomize(pcd, rng)?, adjuncts))
    }

    /// Compresses the stamp's proof for publication, without rerandomizing it.
    ///
    /// For a standard-profile stamp, rerandomize first with
    /// [`Self::rerandomize`]; this method does not check that the caller did.
    /// A standard-profile proof compressed without it still verifies, but it
    /// reveals which step produced it (for example a merge or a lift) and
    /// carries challenges that link it to the proofs that step consumed, such
    /// as a stamp the reader saw before it was merged or lifted. Ragu's
    /// rerandomization hides its input only under the standard profile.
    ///
    /// The proof carries this stamp's own header: the bridge hash of
    /// [`Self::tachygram_set`], and [`Self::anchor`]. Compression does not
    /// check them against the proof: if either was changed after proving,
    /// this succeeds and the compressed stamp fails verification.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if the proof system fails.
    pub fn compress<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &Application<'_, C, R, HEADER_SIZE, AcceleratedProver>,
    ) -> Result<Stamp<ragu::CompressedProof<C>, A>, ragu::Error> {
        let (anchor, tachygram_set) = (self.anchor, self.tachygram_set);
        let (pcd, adjuncts) = self.transaction();
        let (compressed, _) = app.compress(&pcd, rng)?.into_parts();
        Ok(Stamp {
            anchor,
            tachygram_set,
            adjuncts,
            proof: Box::new(compressed),
        })
    }
}

impl Stamp<Compressed> {
    /// Decompresses a wallet publication into a proof under the aggregator
    /// profile, keeping its anchor and tachygram set and starting with no
    /// adjuncts.
    ///
    /// `actions` and `tachygrams` are the set polynomials of the covered action
    /// digests and tachygrams. Ragu verifies the publication's proof while
    /// decompressing it, and rejects polynomials that do not match the proof's
    /// commitments. This checks nothing else: a caller that needs signatures
    /// or coverage checks them first, with
    /// [`Bundle::verify_signatures`](crate::Bundle::verify_signatures) and
    /// [`Bundle::verify_covered`](crate::Bundle::verify_covered).
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if the proof does not verify, the polynomials do
    /// not match it, or decompression fails.
    #[expect(
        clippy::type_complexity,
        reason = "the aggregator cycle and application, spelled whole"
    )]
    pub fn decompress<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &Application<
            '_,
            Profiled<Pasta, Aggregator<HEADER_SIZE>>,
            AggregatorRank,
            HEADER_SIZE,
            AcceleratedProver,
        >,
        actions: &ActionSetPoly,
        tachygrams: &TachygramSetPoly,
    ) -> Result<
        Stamp<
            ragu::Proof<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank>,
            BTreeSet<[u8; 32]>,
        >,
        ragu::Error,
    > {
        let bridge = bridge_hash(self.tachygram_set.into()).into();
        let frame = self.proof.carry::<Transaction>((bridge, self.anchor));
        let (proof, _) = app
            .decompress_with_polynomials(
                rng,
                &frame,
                [actions.as_ref(), tachygrams.as_ref()].map(|poly| poly.iter_coeffs().collect()),
            )?
            .into_parts();
        Ok(Stamp {
            anchor: self.anchor,
            tachygram_set: self.tachygram_set,
            adjuncts: BTreeSet::new(),
            proof: Box::new(proof),
        })
    }
}

impl pool::AnchorSpan {
    /// Import a compressed wallet span at aggregator rank.
    ///
    /// `members` contains the span's member anchors. For a seed span,
    /// `absorbed` contains the tachygrams of the stamp it absorbed. For a
    /// fused span, `absorbed` is empty.
    ///
    /// # Errors
    /// Returns a Ragu error if import fails, including when the supplied
    /// sets do not match the proof.
    ///
    /// # Panics
    /// Panics if either set does not fit the wallet rank.
    pub fn decompress<RNG: CryptoRng>(
        rng: &mut RNG,
        app: &Application<
            '_,
            Profiled<Pasta, Aggregator<HEADER_SIZE>>,
            AggregatorRank,
            HEADER_SIZE,
            AcceleratedProver,
        >,
        frame: &Compressed,
        endpoints: (Anchor, Anchor),
        members: &[Anchor],
        absorbed: &[Tachygram],
    ) -> ragu::Result<ragu::Pcd<Profiled<Pasta, Aggregator<HEADER_SIZE>>, AggregatorRank, Self>>
    {
        let member_set = members.iter().copied().collect::<AnchorSetPoly>();
        let absorbed_set = absorbed.iter().copied().collect::<TachygramSetPoly>();
        app.decompress_with_polynomials(
            rng,
            &frame.clone().carry::<Self>(endpoints),
            [member_set.as_ref(), absorbed_set.as_ref()].map(|poly| poly.iter_coeffs().collect()),
        )
    }
}

impl<P: Proof, A> Stamp<P, A> {
    /// Reconstruct the PCD header and verify the proof.
    ///
    /// # Soundness
    ///
    /// Verification checks the [`Transaction`] header at [`Self::anchor`] with
    /// the [`bridge_hash`] of [`Self::tachygram_set`]. It matches the two
    /// online commitments to the accumulator of `action_digests` and the
    /// supplied tachygram accumulator. Each fixes its [set
    /// polynomial](crate::collections::multiset) and thus its members with
    /// multiplicity.
    ///
    /// Bundle coverage
    /// ([`Bundle::verify_covered`](crate::bundle::Bundle::verify_covered)) and
    /// anchor eligibility are checked separately.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if compression or verification fails.
    /// See [`Proof::verify`] for when verification returns `Ok(false)`.
    pub fn verify_proof<RNG: CryptoRng>(
        &self,
        rng: &mut RNG,
        app: &Application<'_, P::Cycle, P::Rank, HEADER_SIZE, AcceleratedProver>,
        action_digests: impl IntoIterator<Item = ActionDigest>,
    ) -> Result<bool, ragu::Error> {
        let action_set = ActionSetPoly::from_iter(action_digests);

        self.proof.verify(
            rng,
            app,
            (action_set.commit(), self.tachygram_set, self.anchor),
        )
    }
}
