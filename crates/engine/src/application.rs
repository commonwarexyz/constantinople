use crate::block::{ApplicationBlock, EngineBlock, EngineCommitment};
use commonware_actor::Feedback;
use commonware_consensus::{
    Handoff, Reporter,
    simplex::marshal::{Update, ancestry::Ancestry},
};
use commonware_cryptography::{Digested, Digestible, Hasher, PublicKey};
use commonware_glue::stateful::{
    Application as StatefulApplication, ExecutionError, Finality, Input, Proposed, db::DatabaseSet,
};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Metrics, Spawner, Storage};
use commonware_utils::Acknowledgement;
use constantinople_application::consensus::{
    Application, FinalizedArtifacts, FinalizedHookFn, FinalizedTransactions,
    FinalizedTransactionsHookFn,
};
use constantinople_mempool::TransactionSource;
use constantinople_primitives::epoch::{EpochConfig, VoteScheme};
use futures::Stream;
use rand::{CryptoRng, Rng};
use std::{
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll},
};

type InnerApplication<E, H, P, V, I, St> =
    Application<E, H, EngineCommitment<H, P>, VoteScheme<P, V>, P, I, St>;

// An engine block and its inner block share one digest. Pairing the inner block
// with the marshal's digest keeps this conversion synchronous.
fn application_block<H, P>(block: &Digested<EngineBlock<H, P>>) -> Digested<ApplicationBlock<H, P>>
where
    H: Hasher,
    P: PublicKey,
{
    Digested::precomputed(block.inner().inner_shared(), block.digest())
}

pub(crate) struct EngineApplication<E, H, P, V, I, St>
where
    E: Storage + Clock + Metrics + Spawner,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    St: Strategy,
{
    inner: InnerApplication<E, H, P, V, I, St>,
    finalized_hook: Option<FinalizedHookFn<EngineCommitment<H, P>, H, P>>,
    transactions_hook: Option<FinalizedTransactionsHookFn<EngineCommitment<H, P>, H, P>>,
}

/// What the installed hooks need from a finalized batch before it is applied.
pub(crate) struct Captured<H: Hasher> {
    artifacts: Option<FinalizedArtifacts<H>>,
    transactions: Option<FinalizedTransactions<H>>,
}

pub(crate) struct EngineReporter<R, H, P> {
    inner: R,
    _marker: PhantomData<fn() -> (H, P)>,
}

impl<R, H, P> EngineReporter<R, H, P> {
    pub(crate) const fn new(inner: R) -> Self {
        Self {
            inner,
            _marker: PhantomData,
        }
    }
}

impl<R: Clone, H, P> Clone for EngineReporter<R, H, P> {
    fn clone(&self) -> Self {
        Self::new(self.inner.clone())
    }
}

impl<R, H, P> Reporter for EngineReporter<R, H, P>
where
    H: Hasher,
    P: PublicKey,
    R: Reporter<Activity = Update<ApplicationBlock<H, P>>>,
{
    type Activity = Update<EngineBlock<H, P>>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let activity = match activity {
            Update::Tip(round, height, digest) => Update::Tip(round, height, digest),
            Update::Block(block, acknowledgement) => {
                Update::Block(application_block(&block), acknowledgement)
            }
        };
        self.inner.report(activity)
    }
}

impl<E, H, P, V, I, St> EngineApplication<E, H, P, V, I, St>
where
    E: Storage + Clock + Metrics + Spawner,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    St: Strategy,
{
    pub(crate) const fn new(
        inner: InnerApplication<E, H, P, V, I, St>,
        finalized_hook: Option<FinalizedHookFn<EngineCommitment<H, P>, H, P>>,
        transactions_hook: Option<FinalizedTransactionsHookFn<EngineCommitment<H, P>, H, P>>,
    ) -> Self {
        Self {
            inner,
            finalized_hook,
            transactions_hook,
        }
    }
}

impl<E, H, P, V, I, St> Clone for EngineApplication<E, H, P, V, I, St>
where
    E: Storage + Clock + Metrics + Spawner,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    St: Strategy,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            finalized_hook: self.finalized_hook.clone(),
            transactions_hook: self.transactions_hook.clone(),
        }
    }
}

// Marshal waits for every reporter's copy of the acknowledgement.
//
//   Replay reporter     Start preparing a plan -> acknowledge
//   Stateful reporter   Apply and sync the data -> acknowledge
//
// The stateful reporter can use the preparation or replay the body itself.
impl<E, H, P, V, I, St> Reporter for EngineApplication<E, H, P, V, I, St>
where
    E: Storage + Clock + Metrics + Spawner,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    I: Send + 'static,
    St: Strategy,
{
    type Activity = Update<EngineBlock<H, P>>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = activity {
            self.inner
                .prepare_replay(block.inner(), crate::engine::MAX_PENDING_ACKS);
            ack.acknowledge();
        }
        Feedback::Ok
    }
}

struct InnerAncestry<A, H, P>
where
    H: Hasher,
    P: PublicKey,
{
    ancestry: A,

    // `peek` returns a borrow, so the converted head is refreshed whenever
    // polling can change the wrapped stream's head.
    head: Option<Digested<ApplicationBlock<H, P>>>,
}

impl<A, H, P> InnerAncestry<A, H, P>
where
    A: Ancestry<EngineBlock<H, P>>,
    H: Hasher,
    P: PublicKey,
{
    fn new(ancestry: A) -> Self {
        let head = ancestry.peek().map(application_block);
        Self { ancestry, head }
    }
}

impl<A, H, P> Clone for InnerAncestry<A, H, P>
where
    A: Clone,
    H: Hasher,
    P: PublicKey,
{
    fn clone(&self) -> Self {
        Self {
            ancestry: self.ancestry.clone(),
            head: self.head.clone(),
        }
    }
}

// Fields are never pinned structurally, so the cached head can move freely
// even when the digest type itself is not `Unpin`.
impl<A, H, P> Unpin for InnerAncestry<A, H, P>
where
    A: Unpin,
    H: Hasher,
    P: PublicKey,
{
}

impl<A, H, P> Stream for InnerAncestry<A, H, P>
where
    A: Ancestry<EngineBlock<H, P>>,
    H: Hasher,
    P: PublicKey,
{
    type Item = Digested<ApplicationBlock<H, P>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let next = Pin::new(&mut this.ancestry).poll_next(cx);
        this.head = this.ancestry.peek().map(application_block);
        next.map(|block| block.as_ref().map(application_block))
    }
}

impl<A, H, P> Ancestry<ApplicationBlock<H, P>> for InnerAncestry<A, H, P>
where
    A: Ancestry<EngineBlock<H, P>>,
    H: Hasher,
    P: PublicKey,
{
    fn peek(&self) -> Option<&Digested<ApplicationBlock<H, P>>> {
        self.head.as_ref()
    }
}

impl<E, H, P, V, I, St> StatefulApplication<E> for EngineApplication<E, H, P, V, I, St>
where
    E: Rng + Spawner + Storage + Metrics + Clock + CryptoRng,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    I: TransactionSource<EngineCommitment<H, P>, P, H> + Clone + Sync,
    St: Strategy,
{
    type Verifier = VoteScheme<P, V>;
    type Context = commonware_consensus::simplex::types::Context<EngineCommitment<H, P>, P>;
    type Block = EngineBlock<H, P>;
    type Databases = <InnerApplication<E, H, P, V, I, St> as StatefulApplication<E>>::Databases;
    type Captured = Captured<H>;
    type Provider = I;
    type Input = ();

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        InnerApplication::<E, H, P, V, I, St>::sync_targets(block)
    }

    async fn genesis(&mut self) -> Self::Block {
        self.inner.genesis().await.into()
    }

    async fn prepare(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        input: Input<Self::Input, Self::Provider>,
    ) -> Result<Handoff<Proposed<Self, E>>, ExecutionError> {
        Ok(self
            .inner
            .prepare(context, InnerAncestry::new(ancestry), batches, input)
            .await?
            .map(|proposed| Proposed {
                block: proposed.block.into(),
                merkleized: proposed.merkleized,
            }))
    }

    async fn propose(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, E>>, ExecutionError> {
        let proposed = self
            .inner
            .propose(context, InnerAncestry::new(ancestry), batches, input)
            .await?;
        Ok(proposed.map(|proposed| Proposed {
            block: proposed.block.into(),
            merkleized: proposed.merkleized,
        }))
    }

    async fn process(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> Result<Option<<Self::Databases as DatabaseSet<E>>::Merkleized>, ExecutionError> {
        self.inner
            .process(context, InnerAncestry::new(ancestry), batches, finality)
            .await
    }

    async fn capture(
        &mut self,
        context: (E, Self::Context),
        block: &Self::Block,
        batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) -> Self::Captured {
        // Each hook captures only what it observes, so a node without the full hook never
        // copies state artifacts.
        let transactions = if self.transactions_hook.is_some() {
            let transactions =
                InnerApplication::<E, H, P, V, I, St>::capture_transactions(batches, &readers)
                    .await;
            if transactions.is_none() {
                tracing::warn!(
                    height = block.header.height,
                    "transaction-history range was not captured"
                );
            }
            transactions
        } else {
            None
        };
        let artifacts = if self.finalized_hook.is_some() {
            Some(self.inner.capture(context, block, batches, readers).await)
        } else {
            None
        };
        Captured {
            artifacts,
            transactions,
        }
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        if let (Some(hook), Some(transactions)) = (&self.transactions_hook, captured.transactions) {
            hook(block.inner_shared(), transactions);
        }
        if let Some(hook) = &self.finalized_hook {
            let artifacts = captured
                .artifacts
                .expect("finalized artifact capture was skipped while a hook was installed");
            hook(block.inner_shared(), artifacts).await;
        }
    }
}

#[cfg(test)]
mod tests;
