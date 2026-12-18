//! `commonware_glue::stateful` trait integration.

use super::{
    Application, FinalizedArtifacts, FinalizedRange, FinalizedTransactions, db::Databases,
    genesis_block_with_parent, history::header_range_to_target,
};
use commonware_consensus::{Handoff, simplex::marshal::ancestry::Ancestry};
use commonware_cryptography::{Digest, Hasher, PublicKey, certificate::Scheme};
use commonware_glue::stateful::{
    Application as CApplication, ExecutionError, Finality, Input as CInput, Proposed,
    db::DatabaseSet,
};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Metrics, Spawner, Storage};
use commonware_storage::{mmr, qmdb::sync::Target, translator::EightCap};
use commonware_utils::non_empty_range;
use constantinople_mempool::TransactionSource;
use constantinople_primitives::SealedBlock;
use futures::{FutureExt, StreamExt};
use rand::{CryptoRng, Rng};
use std::sync::Arc;
use tracing::Instrument as _;

impl<E, H, C, S, P, I, St> Application<E, H, C, S, P, I, St>
where
    E: Rng + Spawner + Storage + Metrics + Clock + CryptoRng,
    H: Hasher,
    C: Digest,
    S: Scheme<
            Name = P,
            Certificate: commonware_codec::Read<
                Cfg: commonware_cryptography::certificate::ScopeCfg<
                    commonware_consensus::types::Epoch,
                >,
            >,
        >,
    P: PublicKey,
    I: TransactionSource<C, P, H> + Clone + Sync,
    St: Strategy,
{
    /// Captures only the transaction-history range that `batches` appends.
    ///
    /// Returns `None` when the frontier before the batch cannot be read, so an observer that can
    /// do without the range never fails finalization.
    pub async fn capture_transactions(
        batches: &<Databases<E, H, EightCap, St> as DatabaseSet<E>>::Merkleized,
        readers: &<Databases<E, H, EightCap, St> as DatabaseSet<E>>::Readers,
    ) -> Option<FinalizedTransactions<H>> {
        let database = readers.1.read().await.ok()?;
        let (start, operations) = batches.1.operations();
        let pinned_nodes = batches.1.pinned_nodes(&database).ok()?;
        Some(FinalizedRange {
            start,
            end: batches.1.bounds().tip.size,
            root: batches.1.root(),
            pinned_nodes,
            operations,
        })
    }
}

impl<E, H, C, S, P, I, St> CApplication<E> for Application<E, H, C, S, P, I, St>
where
    E: Rng + Spawner + Storage + Metrics + Clock + CryptoRng,
    H: Hasher,
    C: Digest,
    S: Scheme<
            Name = P,
            Certificate: commonware_codec::Read<
                Cfg: commonware_cryptography::certificate::ScopeCfg<
                    commonware_consensus::types::Epoch,
                >,
            >,
        >,
    P: PublicKey,
    I: TransactionSource<C, P, H> + Clone + Sync,
    St: Strategy,
{
    type Verifier = S;
    type Context = commonware_consensus::simplex::types::Context<C, P>;
    type Block = SealedBlock<C, P, H>;
    type Databases = Databases<E, H, EightCap, St>;
    type Captured = FinalizedArtifacts<H>;
    type Provider = I;
    type Input = ();

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        (
            Target {
                root: block.state_sync.ops_root,
                range: non_empty_range!(
                    mmr::Location::new(block.header.state_range.start()),
                    mmr::Location::new(block.header.state_range.end())
                ),
            },
            header_range_to_target(
                block.header.transactions_root,
                block.header.transactions_range.clone(),
            ),
        )
    }

    async fn genesis(&mut self) -> Self::Block {
        genesis_block_with_parent(
            &mut H::default(),
            self.genesis_leader.clone(),
            (
                commonware_consensus::types::View::zero(),
                self.genesis_parent,
            ),
            0,
            self.genesis_state_target.clone(),
            self.genesis_transactions_target.clone(),
        )
    }

    /// Stages the block that [`propose`](Self::propose) would build, or
    /// declines with [`Handoff::Wait`] when no block is built.
    ///
    /// Consensus relays the staged block before the parent certifies and votes
    /// for it once the parent certifies. If another block replaces the parent
    /// first, consensus asks again for the same view on the replacement.
    async fn prepare(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        input: CInput<Self::Input, Self::Provider>,
    ) -> Result<Handoff<Proposed<Self, E>>, ExecutionError> {
        self.propose(context, ancestry, batches, input)
            .instrument(tracing::info_span!("application.prepare"))
            .await
            .map(|proposed| proposed.map_or(Handoff::Wait, Handoff::Stage))
    }

    async fn propose(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        input: CInput<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, E>>, ExecutionError> {
        let mut input = input.provider;
        let mut ancestry = Box::pin(ancestry);
        let Some(parent) = ancestry.next().await.map(Arc::from) else {
            return Ok(None);
        };
        let result = self
            .propose_child(context, parent, batches, &mut input)
            .await;

        // propose_child releases the parent on the strategy's pool, so only
        // the drained ancestry stream remains; the span keeps its drop cost
        // visible in traces.
        {
            let _cleanup = tracing::info_span!("application.propose.cleanup").entered();
            drop(ancestry);
        }
        result
    }

    /// Processes a block on its parent's state.
    ///
    /// `verify_child` checks a candidate in full, verifying its signatures alongside its
    /// execution. Honest voters already accepted a finalized block, so it is only replayed. Its
    /// parent may not be stored, so the replay takes the transaction-history floor from the
    /// block's header.
    async fn process(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> Result<Option<<Self::Databases as DatabaseSet<E>>::Merkleized>, ExecutionError> {
        let mut ancestry = Box::pin(ancestry);
        let Some(block) = ancestry.next().await.map(Arc::from) else {
            return Ok(None);
        };
        let result = match finality {
            // The parent fetch is passed as a future so verify_child can start
            // signature verification (which needs only the block body) while the
            // parent is still in flight.
            Finality::Candidate => {
                self.verify_child(
                    context,
                    block,
                    ancestry.next().map(|parent| parent.map(Arc::from)),
                    batches,
                )
                .await
            }
            Finality::Finalized => self.apply_block(context, &block, batches).await,
        };

        // verify_child's offloaded tasks release a candidate's body and parent, and early
        // rejections drop them inline. The span keeps the drained ancestry stream's drop cost
        // visible in traces.
        {
            let _cleanup = tracing::info_span!("application.process.cleanup").entered();
            drop(ancestry);
        }
        result
    }

    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        _block: &Self::Block,
        batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) -> Self::Captured {
        let state = {
            let database = readers
                .0
                .read()
                .await
                .expect("the stateful actor owns the writer throughout capture");
            let (start, operations) = batches.0.operations();
            let pinned_nodes = batches
                .0
                .ops_pinned_nodes(&database)
                .expect("finalized state frontier must be available before apply");
            FinalizedRange {
                start,
                end: batches.0.bounds().tip.size,
                root: batches.0.ops_root(),
                pinned_nodes,
                operations,
            }
        };

        let transactions = {
            let database = readers
                .1
                .read()
                .await
                .expect("the stateful actor owns the writer throughout capture");
            let (start, operations) = batches.1.operations();
            let pinned_nodes = batches
                .1
                .pinned_nodes(&database)
                .expect("finalized transaction frontier must be available before apply");
            FinalizedRange {
                start,
                end: batches.1.bounds().tip.size,
                root: batches.1.root(),
                pinned_nodes,
                operations,
            }
        };

        FinalizedArtifacts {
            state,
            state_boundary: super::StateBoundary::capture(&batches.0),
            transactions,
        }
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        _block: &Self::Block,
        _captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
    }
}
