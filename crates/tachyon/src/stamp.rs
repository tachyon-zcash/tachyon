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
use proof::{
    App, output,
    transaction::{
        ActionLift, ActionMerge, Actions, FeeFuse, FeeSeed, OutputAction, SpendAction, Transaction,
        TransactionLift, TransactionMerge, TransactionUnmerge,
    },
};
use ragu::{
    Rank as _, WalletRank,
    pasta::Pasta,
    pcd::serialization,
    udon::{curve::Affine as _, field::Field as _},
};
use rand_core::CryptoRng;

use crate::{
    ActionSetPoly, Note, TachygramSetPoly, action,
    bridge_hash::bridge_hash,
    bundle::StateByte,
    digest::{blake2b, poseidon},
    effect,
    entropy::ActionEntropy,
    fee,
    keys::{ProofAuthorizingKey, private},
    pasta::{EpAffine, EqAffine, Fp},
    primitives::{
        ActionDigest, ActionSetCommit, Anchor, RankExceeded, Tachygram, TachygramSetCommit,
    },
    serialization::{read_compactsize, write_compactsize},
    stamp::proof::{delegation, pool, spend, spendable},
    value, witness,
};

mod stamp_sealed {
    pub trait Sealed {}
    impl<P: super::Proof> Sealed for super::Stamp<P> {}
    impl Sealed for () {}
}

/// A bundle carries a [`Stamp`], or `()` when stripped. A stripped bundle's
/// proof is carried by an aggregate whose [`Stamp::adjuncts`] lists its txid.
pub trait StampState: stamp_sealed::Sealed {
    /// A stamp's `hStampTachyon`. See [`blake2b::stamp_digest`].
    ///
    /// A stripped stamp hashes an empty input.
    fn stamp_digest(&self) -> [u8; 32];

    /// The `tachyonBundleState` wire byte for this state.
    fn state_byte() -> StateByte
    where
        Self: Sized;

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

    fn state_byte() -> StateByte {
        StateByte::Stripped
    }

    fn read<R: Read>(_reader: &mut R) -> io::Result<Self> {
        Ok(())
    }

    fn write<W: Write>(&self, _writer: &mut W) -> io::Result<()> {
        Ok(())
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Uncompressed {}
    impl Sealed for super::Compressed {}
}

/// The Ragu proof a [`Stamp`] carries: [`Uncompressed`] or [`Compressed`].
pub trait Proof: sealed::Sealed {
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
        app: &App<'_>,
        header: (ActionSetCommit, TachygramSetCommit, Anchor),
    ) -> Result<bool, ragu::Error>;
}

impl Proof for Uncompressed {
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
        app: &App<'_>,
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
        let [action_slot, tachygram_slot] = self.online_commitments();
        if action_slot != EqAffine::from(header.0) || tachygram_slot != EqAffine::from(header.1) {
            return Ok(false);
        }
        let bridge = bridge_hash(header.1.into()).into();
        app.verify_compressed(&self.clone().carry::<Transaction>((bridge, header.2)))
    }
}

impl<P: Proof> StampState for Stamp<P> {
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
                proof.as_ref(),
            ),
        )
    }

    fn state_byte() -> StateByte {
        StateByte::Stamped
    }

    fn read<R: Read>(reader: &mut R) -> io::Result<Self> {
        Self::read(reader)
    }

    fn write<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.write(writer)
    }
}

impl<P: Proof> Stamp<P> {
    /// Read the stamp trailer from the consensus wire format.
    /// The adjunct list has a compactSize prefix. The proof has no prefix:
    /// consensus fixes the proof state, compressed or full, at every point, so
    /// the reader's proof type gives the encoded length.
    ///
    /// # Errors
    ///
    /// Returns an error if reading fails, any component is
    /// not a canonical encoding, the adjunct txids are not strictly ascending,
    /// or the adjunct count exceeds the standalone bound. The bundle reader
    /// separately checks the combined action and adjunct bound.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let anchor = Anchor::read(&mut reader)?;

        let tachygram_set = TachygramSetCommit::read(&mut reader)?;

        let adjuncts = {
            let n_adjuncts = usize::try_from(read_compactsize(&mut reader)?)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            // Each adjunct and the carrying bundle hold at least a fee change.
            if n_adjuncts + 1 > WalletRank::num_coeffs() - 1 {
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

    /// Write the stamp trailer to the consensus wire format. The adjunct list
    /// has a compactSize prefix. The proof has no prefix, because consensus
    /// fixes the proof state at every point, and is written at the proof
    /// type's encoded length.
    ///
    /// # Errors
    ///
    /// Returns an error if writing fails or the proof has no encoding at the
    /// proof type's encoded length.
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
    /// - [`ProveError::RankExceeded`] if a set the proof commits to does not
    ///   fit `WalletRank`.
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

                let action_set = merged_digests
                    .iter()
                    .copied()
                    .collect::<Result<_, RankExceeded>>()
                    .map_err(ProveError::RankExceeded)?;
                let tachygram_set = merged_tachygrams
                    .iter()
                    .copied()
                    .collect::<Result<_, RankExceeded>>()
                    .map_err(ProveError::RankExceeded)?;
                let (pcd, ()) = app
                    .fuse(
                        rng,
                        ActionMerge,
                        witness::action_merge(
                            (*left_pcd.data(), *right_pcd.data()),
                            action_set,
                            tachygram_set,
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
                            change,
                            &digests,
                            &tachygrams,
                        )
                        .map_err(ProveError::RankExceeded)?,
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
            .collect::<Result<TachygramSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?
            .commit();
        Ok((
            Stamp {
                anchor,
                tachygram_set,
                adjuncts: BTreeSet::new(),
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
    /// A set the proof commits to does not fit `WalletRank`.
    #[display("set too large: {_0}")]
    RankExceeded(RankExceeded),
}

/// An uncompressed Ragu proof.
pub type Uncompressed = ragu::Proof<Pasta, WalletRank>;

/// A compressed Ragu proof.
pub type Compressed = ragu::CompressedProof<Pasta>;

/// A stamp carrying an anchor, a tachygram set commitment, and a proof.
///
/// The PCD header `(tachygram_bridge, anchor)` is entirely not stored
/// here. A verifier must reconstruct the header from public data and check the
/// proof's output slots against the covered actions and
/// [`Self::tachygram_set`].
///
/// In this crate, lifting, merging and unmerging take an [`Uncompressed`]
/// proof. [`Self::compress`] produces a stamp with a [`Compressed`] proof for
/// publication. A stamp with either proof type can be read, written and
/// verified. The crate cannot decompress a proof.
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
pub struct Stamp<P: Proof> {
    /// The historic pool state for which this stamp is valid.
    pub anchor: Anchor,

    /// The commitment to the covered bundles' tachygram union.
    pub tachygram_set: TachygramSetCommit,

    /// The txids of the other transactions whose bundles this stamp covers,
    /// empty for an autonome. The bundle carrying this stamp is never listed.
    ///
    /// [`Self::merge`] and [`Self::unmerge`] write the list. Neither the stamp
    /// proof nor a signature binds it; it enters only `hStampTachyon`.
    pub adjuncts: BTreeSet<[u8; 32]>,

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

    /// Proves the merge of two stamps, returning the merged `(digests,
    /// tachygrams, anchor, proof)`. The proof is not rerandomized.
    ///
    /// Both stamps must share the same anchor (use [`TransactionLift`] to align
    /// first).
    ///
    /// Each side is `(digests, tachygrams, anchor, proof)`, where the digest
    /// list reconstructs the `ActionCommit` multiset that `TransactionMerge`
    /// verifies via Schwartz-Zippel. Digests are derived from public action
    /// data by the caller and are never stored on the stamp; the merged
    /// (concatenated) digest list is returned so a fold can carry it
    /// forward without re-deriving.
    ///
    /// # Errors
    ///
    /// Returns [`ProveError::ProofFailed`] if a proof-system step fails, or
    /// [`ProveError::RankExceeded`] if a tachygram or action set does not fit
    /// `WalletRank`.
    #[expect(
        clippy::type_complexity,
        reason = "the digests, tachygrams, anchor and proof of each stamp"
    )]
    fn prove_merge<RNG: CryptoRng>(
        rng: &mut RNG,
        app: &App<'_>,
        (left_digests, left_tachygrams, left_anchor, left_proof): (
            BTreeSet<ActionDigest>,
            BTreeSet<Tachygram>,
            Anchor,
            Box<Uncompressed>,
        ),
        (right_digests, right_tachygrams, right_anchor, right_proof): (
            BTreeSet<ActionDigest>,
            BTreeSet<Tachygram>,
            Anchor,
            Box<Uncompressed>,
        ),
    ) -> Result<
        (
            BTreeSet<ActionDigest>,
            BTreeSet<Tachygram>,
            Anchor,
            Box<Uncompressed>,
        ),
        ProveError,
    > {
        let left_tg_poly = left_tachygrams
            .iter()
            .copied()
            .collect::<Result<TachygramSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?;

        let right_tg_poly = right_tachygrams
            .iter()
            .copied()
            .collect::<Result<TachygramSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?;

        let left_bridge = bridge_hash(left_tg_poly.commit().into()).into();
        let right_bridge = bridge_hash(right_tg_poly.commit().into()).into();
        let left_pcd = left_proof.carry::<Transaction>((left_bridge, left_anchor));
        let right_pcd = right_proof.carry::<Transaction>((right_bridge, right_anchor));

        let merged_digests: BTreeSet<ActionDigest> =
            left_digests.union(&right_digests).copied().collect();
        let tachygrams: BTreeSet<Tachygram> =
            left_tachygrams.union(&right_tachygrams).copied().collect();

        let (pcd, ()) = app
            .fuse(
                rng,
                TransactionMerge,
                witness::transaction_merge(
                    (*left_pcd.data(), *right_pcd.data()),
                    merged_digests
                        .iter()
                        .copied()
                        .collect::<Result<_, RankExceeded>>()
                        .map_err(ProveError::RankExceeded)?,
                    tachygrams
                        .iter()
                        .copied()
                        .collect::<Result<_, RankExceeded>>()
                        .map_err(ProveError::RankExceeded)?,
                ),
                left_pcd,
                right_pcd,
            )
            .map_err(ProveError::ProofFailed)?;

        Ok((
            merged_digests,
            tachygrams,
            pcd.data().1,
            Box::new(pcd.proof().clone()),
        ))
    }

    /// Advances the stamp's anchor along `spans`. The first span must contain
    /// the stamp's anchor, and each later span must contain the previous span's
    /// `anchor_end`.
    ///
    /// # Errors
    ///
    /// Returns [`ProveError::ProofFailed`] if a proof-system operation fails,
    /// or [`ProveError::RankExceeded`] if the action set does not fit
    /// `WalletRank`.
    fn prove_lift<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &App<'_>,
        action_digests: impl IntoIterator<Item = ActionDigest>,
        spans: Vec<ragu::Pcd<Pasta, WalletRank, pool::AnchorSpan>>,
    ) -> Result<Self, ProveError> {
        let action_set = action_digests
            .into_iter()
            .collect::<Result<ActionSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?;
        let bridge = bridge_hash(self.tachygram_set.into()).into();
        let mut transaction_pcd = self.proof.carry::<Transaction>((bridge, self.anchor));
        for span in spans {
            transaction_pcd = app
                .fuse(
                    rng,
                    TransactionLift,
                    witness::transaction_lift(
                        (*transaction_pcd.data(), *span.data()),
                        action_set.clone(),
                    ),
                    transaction_pcd,
                    span,
                )
                .map_err(ProveError::ProofFailed)?
                .0;
        }
        let (proof, (_, anchor)) = transaction_pcd.into_parts();

        Ok(Self {
            anchor,
            tachygram_set: self.tachygram_set,
            adjuncts: self.adjuncts,
            proof: Box::new(proof),
        })
    }

    /// Advances the stamp's anchor along `spans`, computing the action digests
    /// from the covered action and fee descriptors.
    /// Successful construction does not guarantee that the lifted stamp
    /// verifies.
    ///
    /// The lifted proof is not rerandomized, so it shows the prior stamp's
    /// header and the span's header.
    /// If `spans` is empty, returns the original stamp without inspecting the
    /// descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`ProveError::ProofFailed`] if a proof-system operation fails,
    /// or [`ProveError::RankExceeded`] if a set does not fit `WalletRank`.
    ///
    /// # Panics
    ///
    /// Panics when digesting a hand-built map holding an identity `cv` or `rk`.
    pub fn lift<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &App<'_>,
        descriptors: &BTreeMap<action::Descriptor, (Tachygram, Tachygram)>,
        fee_descriptors: &BTreeMap<fee::Descriptor, Tachygram>,
        spans: Vec<ragu::Pcd<Pasta, WalletRank, pool::AnchorSpan>>,
    ) -> Result<Self, ProveError> {
        if spans.is_empty() {
            return Ok(self);
        }
        let mut action_digests = BTreeSet::new();
        for (descriptor, &pair) in descriptors {
            action_digests.insert(descriptor.digest(pair));
        }
        for (descriptor, &change) in fee_descriptors {
            action_digests.insert(descriptor.digest(change));
        }

        self.prove_lift(rng, app, action_digests, spans)
    }

    /// Merges two stamps into one covering stamp, without rerandomizing it.
    /// Successful construction does not guarantee that the merged stamp
    /// verifies.
    ///
    /// Each side supplies borrowed action and fee maps, from which the action
    /// digests and tachygrams for the merge proof are derived.
    ///
    /// The merged stamp lists both stamps' adjuncts and `right_txid`, the txid
    /// of the one transaction the right stamp covers without listing, which
    /// the caller takes from that transaction's plan or from the published
    /// transaction.
    ///
    /// This method cannot check `right_txid`. A wrong txid yields an aggregate
    /// that consensus rejects, because its list omits a transaction it covers
    /// and can name one it does not.
    ///
    /// A quotient that has no transaction it covers without listing is not a
    /// valid right stamp; see [`Self::unmerge`].
    ///
    /// # Errors
    ///
    /// Returns [`ProveError::ProofFailed`] if a proof-system operation fails,
    /// or [`ProveError::RankExceeded`] if a set does not fit `WalletRank`.
    ///
    /// # Panics
    ///
    /// Panics when digesting a hand-built map holding an identity `cv` or `rk`.
    #[expect(
        clippy::type_complexity,
        reason = "the stamp, txid and covered bundles of the absorbed side"
    )]
    pub fn merge<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &App<'_>,
        (left_desc, left_fees): (
            &BTreeMap<action::Descriptor, (Tachygram, Tachygram)>,
            &BTreeMap<fee::Descriptor, Tachygram>,
        ),
        (right_stamp, right_txid, right_desc, right_fees): (
            Self,
            [u8; 32],
            &BTreeMap<action::Descriptor, (Tachygram, Tachygram)>,
            &BTreeMap<fee::Descriptor, Tachygram>,
        ),
    ) -> Result<Self, ProveError> {
        let mut left_digests = BTreeSet::new();
        let mut left_tachygrams = BTreeSet::new();
        for (descriptor, &pair) in left_desc {
            left_tachygrams.extend(<[Tachygram; 2]>::from(pair));
            left_digests.insert(descriptor.digest(pair));
        }
        for (descriptor, &change) in left_fees {
            left_tachygrams.insert(change);
            left_digests.insert(descriptor.digest(change));
        }

        let mut right_digests = BTreeSet::new();
        let mut right_tachygrams = BTreeSet::new();
        for (descriptor, &pair) in right_desc {
            right_tachygrams.extend(<[Tachygram; 2]>::from(pair));
            right_digests.insert(descriptor.digest(pair));
        }
        for (descriptor, &change) in right_fees {
            right_tachygrams.insert(change);
            right_digests.insert(descriptor.digest(change));
        }

        let (_, tachygrams, anchor, merged_proof) = Self::prove_merge(
            rng,
            app,
            (left_digests, left_tachygrams, self.anchor, self.proof),
            (
                right_digests,
                right_tachygrams,
                right_stamp.anchor,
                right_stamp.proof,
            ),
        )?;

        let tachygram_set = tachygrams
            .iter()
            .copied()
            .collect::<Result<TachygramSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?
            .commit();
        let mut adjuncts = self.adjuncts;
        adjuncts.extend(right_stamp.adjuncts);
        adjuncts.insert(right_txid);

        Ok(Self {
            anchor,
            tachygram_set,
            adjuncts,
            proof: merged_proof,
        })
    }

    /// Divides this stamp by a divisor stamp at the same anchor, removing the
    /// divisor's covered actions, fees and tachygrams. The quotient is not
    /// rerandomized.
    ///
    /// Each side supplies borrowed action and fee maps. The quotient's action
    /// digests and tachygrams are the dividend's less the divisor's. A divisor
    /// that does not divide this stamp can produce a proof that fails
    /// verification, even when construction succeeds.
    ///
    /// The quotient lists this stamp's adjuncts less the divisor's adjuncts and
    /// `divisor_txid`, the txid of the one transaction the divisor covers
    /// without listing. A divisor this stamp does not list is not rejected.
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
    /// Returns [`ProveError::ProofFailed`] if a proof-system operation fails,
    /// or [`ProveError::RankExceeded`] if a set does not fit `WalletRank`.
    ///
    /// # Panics
    ///
    /// Panics when digesting a hand-built map holding an identity `cv` or `rk`.
    #[expect(
        clippy::type_complexity,
        reason = "the stamp, txid and covered bundles of the divisor"
    )]
    pub fn unmerge<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &App<'_>,
        (descriptors, fees): (
            &BTreeMap<action::Descriptor, (Tachygram, Tachygram)>,
            &BTreeMap<fee::Descriptor, Tachygram>,
        ),
        (divisor_stamp, divisor_txid, divisor_desc, divisor_fees): (
            Self,
            [u8; 32],
            &BTreeMap<action::Descriptor, (Tachygram, Tachygram)>,
            &BTreeMap<fee::Descriptor, Tachygram>,
        ),
    ) -> Result<Self, ProveError> {
        let mut digests = BTreeSet::new();
        let mut tachygrams_all = BTreeSet::new();
        for (descriptor, &pair) in descriptors {
            tachygrams_all.extend(<[Tachygram; 2]>::from(pair));
            digests.insert(descriptor.digest(pair));
        }
        for (descriptor, &change) in fees {
            tachygrams_all.insert(change);
            digests.insert(descriptor.digest(change));
        }

        let mut divisor_digests = BTreeSet::new();
        let mut divisor_tachygrams = BTreeSet::new();
        for (descriptor, &pair) in divisor_desc {
            divisor_tachygrams.extend(<[Tachygram; 2]>::from(pair));
            divisor_digests.insert(descriptor.digest(pair));
        }
        for (descriptor, &change) in divisor_fees {
            divisor_tachygrams.insert(change);
            divisor_digests.insert(descriptor.digest(change));
        }

        let quotient_action_set = digests
            .difference(&divisor_digests)
            .copied()
            .collect::<Result<ActionSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?;

        let dividend_tachygram_set = tachygrams_all
            .iter()
            .copied()
            .collect::<Result<TachygramSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?;
        let quotient_tachygram_set = tachygrams_all
            .difference(&divisor_tachygrams)
            .copied()
            .collect::<Result<TachygramSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?;
        let tachygram_set = quotient_tachygram_set.commit();
        let divisor_tachygram_set = divisor_tachygrams
            .iter()
            .copied()
            .collect::<Result<TachygramSetPoly, RankExceeded>>()
            .map_err(ProveError::RankExceeded)?;

        let dividend_bridge = bridge_hash(dividend_tachygram_set.commit().into()).into();
        let divisor_bridge = bridge_hash(divisor_tachygram_set.commit().into()).into();
        let dividend_pcd = self
            .proof
            .carry::<Transaction>((dividend_bridge, self.anchor));
        let divisor_pcd = divisor_stamp
            .proof
            .carry::<Transaction>((divisor_bridge, divisor_stamp.anchor));

        let (pcd, ()) = app
            .fuse(
                rng,
                TransactionUnmerge,
                witness::transaction_unmerge(
                    (*dividend_pcd.data(), *divisor_pcd.data()),
                    quotient_action_set,
                    quotient_tachygram_set,
                ),
                dividend_pcd,
                divisor_pcd,
            )
            .map_err(ProveError::ProofFailed)?;

        let (proof, (_, anchor)) = pcd.into_parts();

        Ok(Self {
            anchor,
            tachygram_set,
            adjuncts: self
                .adjuncts
                .difference(&divisor_stamp.adjuncts)
                .copied()
                .filter(|txid| *txid != divisor_txid)
                .collect(),
            proof: Box::new(proof),
        })
    }

    /// Rerandomizes the stamp's full proof with fresh randomness.
    ///
    /// Afterwards the proof no longer shows the headers of the proofs its last
    /// step consumed; Ragu intends, without a proof, that it can no longer be
    /// matched to them. The stamp's own header and its action and tachygram set
    /// polynomials stay visible: rerandomizing does not hide them. Call this
    /// before compressing a stamp for publication or handing a full proof to
    /// someone else.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if the proof system fails.
    pub fn rerandomize<RNG: CryptoRng>(
        self,
        rng: &mut RNG,
        app: &App<'_>,
    ) -> Result<Self, ragu::Error> {
        let bridge = bridge_hash(self.tachygram_set.into()).into();
        let pcd = self.proof.carry::<Transaction>((bridge, self.anchor));
        let (proof, _) = app.rerandomize(pcd, rng)?.into_parts();
        Ok(Self {
            proof: Box::new(proof),
            ..self
        })
    }

    /// Compresses the stamp's proof for publication, without rerandomizing it.
    ///
    /// Rerandomize first with [`Self::rerandomize`]. A proof compressed without
    /// it still verifies, but it reveals which step produced it (for example a
    /// merge or a lift) and carries challenges that link it to the proofs that
    /// step consumed, such as a stamp the reader saw before it was merged or
    /// lifted.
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
        app: &App<'_>,
    ) -> Result<Stamp<Compressed>, ragu::Error> {
        let bridge = bridge_hash(self.tachygram_set.into()).into();
        let pcd = self.proof.carry::<Transaction>((bridge, self.anchor));
        let (compressed, _) = app.compress(&pcd, rng)?.into_parts();
        Ok(Stamp {
            anchor: self.anchor,
            tachygram_set: self.tachygram_set,
            adjuncts: self.adjuncts,
            proof: Box::new(compressed),
        })
    }
}

impl<P: Proof> Stamp<P> {
    /// Reconstruct the PCD header and verify the proof.
    ///
    /// # Soundness
    ///
    /// Verification checks the [`Transaction`] header at [`Self::anchor`] with
    /// the [`bridge_hash`] of [`Self::tachygram_set`]. It matches the two
    /// online commitments to the accumulator of `action_digests` and the
    /// supplied tachygram accumulator. Each fixes its [set
    /// polynomial](crate::collections::multiset) and thus its roots with
    /// multiplicity.
    ///
    /// Bundle coverage
    /// ([`Bundle::verify_covered`](crate::bundle::Bundle::verify_covered)) and
    /// anchor eligibility are checked separately.
    ///
    /// # Errors
    ///
    /// Returns [`ragu::Error`] if compression or verification fails.
    /// See [`Proof::verify`] for when verification returns `Ok(false)`. Too
    /// many action digests for one set polynomial also give `Ok(false)`: no
    /// accumulator the proof attests can be theirs.
    pub fn verify_proof<RNG: CryptoRng>(
        &self,
        rng: &mut RNG,
        app: &App<'_>,
        action_digests: impl IntoIterator<Item = ActionDigest>,
    ) -> Result<bool, ragu::Error> {
        let Ok(action_set) = action_digests
            .into_iter()
            .collect::<Result<ActionSetPoly, RankExceeded>>()
        else {
            return Ok(false);
        };

        self.proof.verify(
            rng,
            app,
            (action_set.commit(), self.tachygram_set, self.anchor),
        )
    }
}
