//! Shared type aliases for the engine crate.
//!
//! These canonical aliases give a single definition to the core block,
//! coding, marshal, probe, and finalization types that appear throughout the
//! engine and test modules.

use crate::application::{EngineApplication, EngineReporter};
pub use crate::block::{EngineBlock, EngineCommitment};
use commonware_actor::Feedback;
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_consensus::{
    Reporter, Reporters,
    simplex::{
        self,
        marshal::{
            coding::{
                Coding, Marshaled, shards,
                types::{CodedBlock, StoredCodedBlock},
            },
            core::Mailbox as MarshalMailbox,
        },
        types::Finalization,
    },
    types::{FixedEpocher, Height},
};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_cryptography_blake3::Blake3;
use commonware_glue::stateful::{
    Stateful,
    db::{ManagedDb, Reader, p2p},
};
use commonware_storage::{
    mmr,
    qmdb::{current::unordered::fixed, sync::Database},
    translator::EightCap,
};
use constantinople_application::consensus::{
    FinalizedHookFn, FinalizedTransactionsHookFn, TransactionHistoryDb,
};
use constantinople_primitives::{
    Account, AccountKey, Header, Sealed,
    epoch::{EpochConfig, LightVerifier, Schedule, VoteScheme},
};
use std::marker::PhantomData;

/// The digestible execution header portion of an [`EngineBlock`].
pub type EngineHeader<H, P> = Sealed<Header<EngineCommitment<H, P>, <H as Hasher>::Digest, P>, H>;

/// The erasure-coding variant used by the marshal for block availability.
pub type EngineVariant<H, P> = Coding<EngineBlock<H, P>, ReedSolomon<H>, H, P>;

/// A marshal-coded engine block.
pub type EngineCodedBlock<H, P> = CodedBlock<EngineBlock<H, P>, ReedSolomon<H>, H>;

/// Marshal mailbox parameterized over the epoch's voting scheme.
pub type EngineMarshalMailbox<H, P, V> = MarshalMailbox<VoteScheme<P, V>, EngineVariant<H, P>>;

/// Read-only access to the finalization certificates marshal has stored.
pub struct FinalizationReader<H: Hasher, P: PublicKey, V: EpochConfig>(
    EngineMarshalMailbox<H, P, V>,
    Schedule<P, V>,
);

impl<H: Hasher, P: PublicKey, V: EpochConfig> FinalizationReader<H, P, V> {
    pub(crate) const fn new(
        mailbox: EngineMarshalMailbox<H, P, V>,
        schedule: Schedule<P, V>,
    ) -> Self {
        Self(mailbox, schedule)
    }

    /// Returns the finalization stored locally for `height`, if any. This never fetches from peers.
    pub async fn get(&self, height: Height) -> Option<LightFinalization<P, V, H>> {
        let full = self.0.get_finalization(height).await?;
        let tree = self.1.super_tree(full.round().epoch())?;
        Some(Finalization {
            proposal: full.proposal,
            certificate: tree.prove_certificate(full.certificate)?,
        })
    }
}

/// Probe mailbox parameterized over the epoch's voting scheme.
pub type EngineProbeMailbox<H, P, V> =
    commonware_glue::stateful::probe::Mailbox<VoteScheme<P, V>, EngineVariant<H, P>>;

/// A finalization certificate over the epoch's voting scheme.
pub type EngineFinalization<P, V, H = Blake3> =
    Finalization<VoteScheme<P, V>, EngineCommitment<H, P>>;

/// A finalization with signer paths to the epoch super root.
pub type LightFinalization<P, V, H = Blake3> =
    Finalization<LightVerifier<P, V>, EngineCommitment<H, P>>;

/// Simplex activity stream observed by the engine, used by the optional
/// `simplex_observer` reporter slot in [`crate::Config`].
pub type EngineActivity<P, V, H = Blake3> =
    simplex::types::Activity<VoteScheme<P, V>, EngineCommitment<H, P>>;

type NoopReporterMarker<P, V, H> = fn() -> (P, V, H);

pub(crate) type EngineFinalizedHook<H, P> = FinalizedHookFn<EngineCommitment<H, P>, H, P>;

pub(crate) type EngineFinalizedTransactionsHook<H, P> =
    FinalizedTransactionsHookFn<EngineCommitment<H, P>, H, P>;

/// A no-op [`Reporter`] over [`EngineActivity`].
///
/// Pass `None::<NoopActivityReporter<P, V>>` to [`crate::Config::simplex_observer`]
/// when no external observer is wired in. The type parameter exists only to
/// pin the activity type; the reporter never forwards anything.
pub struct NoopActivityReporter<P, V, H = Blake3>(PhantomData<NoopReporterMarker<P, V, H>>);

impl<P, V, H> Default for NoopActivityReporter<P, V, H> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<P, V, H> Clone for NoopActivityReporter<P, V, H> {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl<P, V, H> std::fmt::Debug for NoopActivityReporter<P, V, H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoopActivityReporter").finish()
    }
}

impl<P, V, H> Reporter for NoopActivityReporter<P, V, H>
where
    P: PublicKey,
    V: EpochConfig,
    H: Hasher,
{
    type Activity = EngineActivity<P, V, H>;

    fn report(&mut self, _: Self::Activity) -> Feedback {
        Feedback::Ok
    }
}

pub(crate) type CodingBlock<H, P> = StoredCodedBlock<EngineBlock<H, P>, ReedSolomon<H>, H>;

pub type StateDb<E, H, T> = fixed::Db<mmr::Family, E, AccountKey, Account, H, EightCap, 32, T>;

pub type StateSyncDb<E, H, T> = Reader<StateDb<E, H, T>>;

type StateSnapshot<E, H, T> = <StateDb<E, H, T> as ManagedDb<E>>::Snapshot;
type TransactionSnapshot<E, H, T> = <TransactionDb<E, H, T> as ManagedDb<E>>::Snapshot;
pub(crate) type Snapshots<E, H, T> = (StateSnapshot<E, H, T>, TransactionSnapshot<E, H, T>);

pub(crate) type StateResolverMailbox<E, H, T> = p2p::Mailbox<
    mmr::Family,
    <StateDb<E, H, T> as Database>::Op,
    <StateDb<E, H, T> as Database>::Digest,
>;

pub(crate) type StateResolverActor<E, P, M, B, H, T> =
    p2p::Actor<E, P, M, B, mmr::Family, Snapshots<E, H, T>, StateSnapshot<E, H, T>>;

pub type TransactionDb<E, H, T> = TransactionHistoryDb<E, H, T>;

pub type TransactionSyncDb<E, H, T> = Reader<TransactionDb<E, H, T>>;

pub(crate) type TransactionResolverMailbox<E, H, T> = p2p::Mailbox<
    mmr::Family,
    <TransactionDb<E, H, T> as Database>::Op,
    <TransactionDb<E, H, T> as Database>::Digest,
>;

pub(crate) type TransactionResolverActor<E, P, M, B, H, T> =
    p2p::Actor<E, P, M, B, mmr::Family, Snapshots<E, H, T>, TransactionSnapshot<E, H, T>>;

pub(crate) type App<E, H, P, V, I, St> = EngineApplication<E, H, P, V, I, St>;

pub(crate) type AppMailbox<E, H, P, V, I, St> =
    commonware_glue::stateful::Mailbox<E, App<E, H, P, V, I, St>>;

pub(crate) type EngineMarshalReporters<E, H, P, V, I, St, R> =
    Reporters<AppMailbox<E, H, P, V, I, St>, EngineReporter<R, H, P>>;

pub(crate) type SchemeProvider<P, V> = Schedule<P, V>;

pub(crate) type StatefulApp<E, H, P, V, I, St> = Stateful<
    E,
    App<E, H, P, V, I, St>,
    EngineVariant<H, P>,
    (
        StateResolverMailbox<E, H, St>,
        TransactionResolverMailbox<E, H, St>,
    ),
    St,
>;

pub(crate) type MarshaledApp<E, H, P, V, I, St> = Marshaled<
    E,
    AppMailbox<E, H, P, V, I, St>,
    EngineBlock<H, P>,
    ReedSolomon<H>,
    H,
    SchemeProvider<P, V>,
    St,
    FixedEpocher,
>;

pub(crate) type ShardsEngine<E, B, M, H, P, V, T> =
    shards::Engine<E, SchemeProvider<P, V>, B, M, ReedSolomon<H>, H, EngineBlock<H, P>, P, T>;

pub(crate) type ShardsMailbox<H, P> = shards::Mailbox<EngineBlock<H, P>, ReedSolomon<H>, H>;

/// Reporter combinator that fans simplex activity to the marshaled
/// application and an optional external observer.
pub(crate) type VotingApp<E, H, P, V, I, St> =
    crate::mac_gate::Gated<E, H, P, V, MarshaledApp<E, H, P, V, I, St>>;

pub(crate) type SimplexReporter<E, H, P, V, I, St, O> = Reporters<VotingApp<E, H, P, V, I, St>, O>;

pub(crate) type SimplexEngine<E, B, H, P, V, L, St, I, O> = simplex::Engine<
    E,
    VoteScheme<P, V>,
    L,
    B,
    EngineCommitment<H, P>,
    VotingApp<E, H, P, V, I, St>,
    VotingApp<E, H, P, V, I, St>,
    SimplexReporter<E, H, P, V, I, St, O>,
    St,
>;
