//! Propose, verify, and apply entry points.

use super::{
    Application, INVALID_APPROVAL,
    body::{verify_authentication, wait_for_timestamp},
    db::MerkleizedDatabases,
    execution::{
        MacProposalMode, apply_prepared_body, commitments_match, execute_body, execute_proposal,
        prepare_lazy,
    },
    history::parent_transactions_inactivity_floor,
    invalid, reject_verify, time,
};
use commonware_codec::EncodeSize as _;
use commonware_consensus::simplex::types::Context;
use commonware_cryptography::{Digest, Digestible, Hasher, PublicKey, certificate::Scheme};
use commonware_glue::stateful::{
    Application as CApplication, ExecutionError, Proposed,
    db::{DatabaseSet, Merkleized as _},
};
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Metrics, Spawner, Storage, telemetry::traces::TracedExt as _};
use commonware_storage::mmr;
use constantinople_mempool::TransactionSource;
use constantinople_primitives::{
    Block, Header, Sealable, SealedBlock, StateSyncProof, TransactionPublicKey, approval,
    epoch::{EPOCH_LENGTH, handoff, is_boundary},
    proposal::MAXIMUM_BLOCK_SIZE,
};
use futures::TryFutureExt as _;
use rand::{CryptoRng, Rng};
use std::{future::Future, sync::Arc};
use tracing::{Instrument as _, error, info, info_span, warn};

impl<E, H, C, S, P, I, St> Application<E, H, C, S, P, I, St>
where
    E: Storage + Metrics + Clock + Spawner,
    C: Digest,
    H: Hasher,
    P: PublicKey,
    St: Strategy,
{
    /// Proposes a child block from an already fetched parent.
    #[doc(hidden)]
    #[boxed]
    #[tracing::instrument(
        name = "application.propose",
        skip_all,
        fields(
            epoch = context.round.epoch().get().traced(),
            view = context.round.view().get().traced(),
            parent_height = parent.header.height.traced(),
            height = (parent.header.height + 1).traced(),
        )
    )]
    pub async fn propose_child(
        &mut self,
        (runtime, context): (E, Context<C, P>),
        parent: Arc<SealedBlock<C, P, H>>,
        batches: <<Self as CApplication<E>>::Databases as DatabaseSet<E>>::Unmerkleized,
        input: &mut I,
    ) -> Result<Option<Proposed<Self, E>>, ExecutionError>
    where
        E: Rng + Spawner + Storage + Metrics + Clock + CryptoRng,
        S: Scheme<
                Name = P,
                Certificate: commonware_codec::Read<
                    Cfg: commonware_cryptography::certificate::ScopeCfg<
                        commonware_consensus::types::Epoch,
                    >,
                >,
            >,
        I: TransactionSource<C, P, H> + Sync,
        St: Strategy,
    {
        let parent_digest = parent.digest();
        let parent_height = parent.header.height;
        let parent_timestamp = parent.header.timestamp;
        let Some(height) = parent_height.checked_add(1) else {
            return Ok(None);
        };
        let next_epoch = handoff(&self.checkpoints, height);
        if context.round.epoch().get() != height / EPOCH_LENGTH
            || (is_boundary(height) && next_epoch.is_none())
        {
            return Ok(None);
        }

        // Hold both admission modes fixed across all mempool refills.
        let mac_mode = match &self.coded_macs {
            Some(fallback) => MacProposalMode::Coded(fallback.snapshot()),
            None if self.mac.is_some() => MacProposalMode::Detached,
            None => MacProposalMode::Disabled,
        };

        // Select from the mempool, then execute the selection best effort
        // against the parent's state: anything inapplicable there fails its
        // position or balance check and is dropped, and the block tops up from
        // the live mempool toward the proposal budget.
        let seed = input
            .propose(&parent.header, context.round, 0)
            .instrument(info_span!("application.propose.input"))
            .await;
        let (state_batch, transaction_batch) = batches;
        let execution = execute_proposal(
            self.strategy.clone(),
            &runtime,
            state_batch,
            transaction_batch,
            parent_transactions_inactivity_floor(&parent),
            &parent.header,
            context.round,
            seed,
            input,
            self.skip_final_refill,
            mac_mode,
        )
        .await?;

        // The last parent reference destroys the whole body, and transaction
        // count cannot predict whether this is it. Rayon runs a spawned job
        // inline only after an awaited future has measured the hand-off round
        // trip at its call site, so dropping the future unawaited keeps every
        // cleanup off this task on a multi-worker pool.
        let drop_span = info_span!("application.propose.drop_parent");
        let drop_work = parent.body.len();
        drop(
            self.strategy
                .spawn(drop_work, move |_| drop_span.in_scope(|| drop(parent))),
        );

        // Stamp the child no earlier than its parent and commit it to the
        // executed state and transaction-history roots.
        let header = Header {
            context,
            parent: parent_digest,
            height,
            timestamp: time::child_timestamp_ms(&runtime, parent_timestamp),
            state_root: execution.block.state.root(),
            state_range: execution.block.state_sync_range.clone(),
            transactions_root: execution.block.transactions.root(),
            next_epoch,
            transactions_range: execution.block.transactions_range.clone(),
        };
        let state_sync = StateSyncProof {
            ops_root: execution.block.state.ops_root(),
            witness: execution.block.state.ops_root_witness().clone(),
        };
        let (body, body_size) = if execution.has_mac {
            let Some((committee, proposer)) = self.mac_proposer(&header.context.leader) else {
                warn!(
                    height,
                    reason = INVALID_APPROVAL,
                    "application.propose.reject"
                );
                return Ok(None);
            };
            let namespace = self.transaction_namespace;
            let mut body = execution.body;
            let body_size = execution.body_size;
            let Some(result) = self
                .strategy
                .spawn(body.len(), move |strategy| {
                    if let MacProposalMode::Coded(fallback) = mac_mode {
                        let size = if fallback == approval::FallbackSnapshot::default() {
                            body_size
                        } else {
                            if !fallback.attach(Arc::make_mut(&mut body).as_mut_slice()) {
                                return None;
                            }
                            body.encode_size()
                        };
                        return approval::verify_coded(
                            namespace, &body, &committee, proposer, &strategy,
                        )
                        .then_some((body, size));
                    }
                    (approval::attach(Arc::make_mut(&mut body).as_mut_slice())
                        && approval::verify(namespace, &body, &committee, proposer, &strategy))
                    .then(|| {
                        let size = body.encode_size();
                        (body, size)
                    })
                })
                .await
            else {
                warn!(
                    height,
                    reason = INVALID_APPROVAL,
                    "application.propose.reject"
                );
                return Ok(None);
            };
            result
        } else {
            (execution.body, execution.body_size)
        };
        let block = Block {
            header,
            state_sync,
            body,
        };

        let encoded_size = block.header.encode_size() + block.state_sync.encode_size() + body_size;
        debug_assert_eq!(encoded_size, block.encode_size());

        // A transaction source may exceed its budget. Trimming here would
        // invalidate the execution commitments.
        if encoded_size > MAXIMUM_BLOCK_SIZE {
            warn!(
                height = block.header.height,
                encoded_size,
                maximum_size = MAXIMUM_BLOCK_SIZE,
                "application.propose.oversized"
            );
            return Ok(None);
        }

        let block = block.seal(&mut H::default());
        self.proposed_transactions
            .inc_by(execution.block.transaction_count as u64);

        info!(
            epoch = block.header.context.round.epoch().get(),
            view = block.header.context.round.view().get(),
            height = block.header.height,
            txs = execution.block.transaction_count,
            timestamp = block.header.timestamp,
            "application.propose.complete"
        );

        Ok(Some(Proposed {
            block,
            merkleized: execution.block.into_merkleized(),
        }))
    }

    /// Verifies a child block against a parent that may still be in flight.
    #[doc(hidden)]
    #[boxed]
    #[tracing::instrument(
        name = "application.verify",
        skip_all,
        fields(
            height = block.header.height.traced(),
            parent_height = tracing::field::Empty,
        )
    )]
    pub async fn verify_child(
        &mut self,
        (runtime, _context): (E, Context<C, P>),
        block: Arc<SealedBlock<C, P, H>>,
        parent: impl Future<Output = Option<Arc<SealedBlock<C, P, H>>>> + Send,
        batches: <<Self as CApplication<E>>::Databases as DatabaseSet<E>>::Unmerkleized,
    ) -> Result<Option<MerkleizedDatabases<E, H, St>>, ExecutionError>
    where
        E: Rng + Spawner + Storage + Metrics + Clock + CryptoRng,
        S: Scheme<
                Name = P,
                Certificate: commonware_codec::Read<
                    Cfg: commonware_cryptography::certificate::ScopeCfg<
                        commonware_consensus::types::Epoch,
                    >,
                >,
            >,
        I: TransactionSource<C, P, H> + Sync,
        St: Strategy,
    {
        // The signature on a boundary must authorize exactly the next registered committee.
        if block.header.context.round.epoch().get() != block.header.height / EPOCH_LENGTH
            || is_boundary(block.header.height) != block.header.next_epoch.is_some()
            || block.header.next_epoch != handoff(&self.checkpoints, block.header.height)
        {
            reject_verify(block.header.height, "wrong_epoch_checkpoint");
            return Ok(None);
        }

        // Reject an oversized block before starting any verification work.
        let encoded_size = block.encode_size();
        if encoded_size > MAXIMUM_BLOCK_SIZE {
            warn!(
                height = block.header.height,
                encoded_size,
                maximum_size = MAXIMUM_BLOCK_SIZE,
                reason = "oversized_block",
                "application.verify.reject"
            );
            return Ok(None);
        }

        if !block.verify_state_root() {
            reject_verify(block.header.height, "state_sync_proof_mismatch");
            return Ok(None);
        }

        // The worker jobs share the immutable body independently of the block header.
        let header = block.header.clone();
        let state_ops_root = block.state_sync.ops_root;
        let body = Arc::clone(&block.body);
        drop(block);

        // Authentication needs the body and the proposer from the consensus-checked header.
        // Start it before the parent fetch so offloaded verification can overlap it.
        let (state_batch, transaction_batch) = batches;
        let authentication = verify_authentication::<H, St>(
            self.transaction_namespace,
            Arc::clone(&body),
            self.mac_proposer(&header.context.leader),
            self.coded_macs.is_some(),
            &self.strategy,
        );

        // Wait for the parent, then reject a child stamped before it.
        let Some(parent) = parent
            .instrument(info_span!("application.verify.parent"))
            .await
        else {
            return Ok(None);
        };
        tracing::Span::current().record("parent_height", parent.header.height.traced());

        if !time::is_valid_child_timestamp(parent.header.timestamp, header.timestamp) {
            warn!(
                height = header.height,
                block_ts = header.timestamp,
                parent_ts = parent.header.timestamp,
                reason = "invalid_timestamp",
                "application.verify.reject"
            );
            return Ok(None);
        }

        // Join authentication with execution and the timestamp wait. The adaptive
        // strategy may already have completed authentication inline.
        let execution = execute_body(
            self.strategy.clone(),
            state_batch,
            transaction_batch,
            parent_transactions_inactivity_floor(&parent),
            body,
        );
        let wait = wait_for_timestamp(runtime, time::block_deadline(header.timestamp));

        let result = futures::try_join!(
            authentication.map_err(invalid),
            execution,
            wait.map_err(invalid)
        );

        // The last parent reference destroys the whole body, and transaction
        // count cannot predict whether this is it. Rayon runs a spawned job
        // inline only after an awaited future has measured the hand-off round
        // trip at its call site, so dropping the future unawaited keeps every
        // cleanup off this task on a multi-worker pool.
        let drop_span = info_span!("application.verify.drop_parent");
        let drop_work = parent.body.len();
        drop(
            self.strategy
                .spawn(drop_work, move |_| drop_span.in_scope(|| drop(parent))),
        );

        // A failed authentication or execution check rejects the block.
        let execution = match result {
            Ok(((), execution, ())) => execution,
            Err(ExecutionError::Invalid(reason)) => {
                reject_verify(header.height, &reason);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };

        // The recomputed state and transaction-history commitments must match
        // the header.
        if !commitments_match(&header, &execution) {
            return Ok(None);
        }
        if execution.state.ops_root() != state_ops_root {
            reject_verify(header.height, "state_ops_root_mismatch");
            return Ok(None);
        }

        info!(
            epoch = header.context.round.epoch().get(),
            view = header.context.round.view().get(),
            height = header.height,
            txs = execution.transaction_count,
            timestamp = header.timestamp,
            "application.verify.complete"
        );

        Ok(Some(execution.into_merkleized()))
    }

    /// Replays a finalized block into batches, taking its transaction-history floor from its
    /// header. The caller must have authenticated finality for the header digest.
    #[doc(hidden)]
    #[boxed]
    #[tracing::instrument(
        name = "application.apply",
        skip_all,
        fields(height = block.header.height.traced())
    )]
    pub async fn apply_block(
        &mut self,
        (_, _): (E, Context<C, P>),
        block: &SealedBlock<C, P, H>,
        batches: <<Self as CApplication<E>>::Databases as DatabaseSet<E>>::Unmerkleized,
    ) -> Result<Option<MerkleizedDatabases<E, H, St>>, ExecutionError>
    where
        E: Rng + Spawner + Storage + Metrics + Clock + CryptoRng,
        S: Scheme<
                Name = P,
                Certificate: commonware_codec::Read<
                    Cfg: commonware_cryptography::certificate::ScopeCfg<
                        commonware_consensus::types::Epoch,
                    >,
                >,
            >,
        I: TransactionSource<C, P, H> + Sync,
        St: Strategy,
    {
        if !block.verify_state_root() {
            error!(
                height = block.header.height,
                reason = "state_sync_proof_mismatch",
                "application.apply.reject"
            );
            return Ok(None);
        }

        // Finality authenticates the header and its execution commitments. Replay checks the
        // decoded transfers against those commitments. Signature and approval bytes are outside
        // the header digest, so a finalized-body fetch can replace them without changing it.
        let strategy = self.strategy.clone();
        let body = Arc::clone(&block.body);
        let work_size = body.len();
        let height = block.header.height;
        let mac = self.mac_proposer(&block.header.context.leader);
        let prepare_span = info_span!("application.apply.prepare", txs = body.len().traced());
        let Ok((body, digests)) = strategy
            .spawn(work_size, move |s| {
                prepare_span.in_scope(|| {
                    prepare_lazy(&s, &body, |tx| {
                        if !tx.is_mac() {
                            return true;
                        }
                        let local = tx.is_local_mac();
                        mac.as_ref().is_some_and(|(committee, proposer)| {
                            committee.supports(local)
                                && (!local
                                    || tx
                                        .value()
                                        .sender()
                                        .and_then(TransactionPublicKey::as_local_mac)
                                        .is_some_and(|(_, designated)| designated == *proposer))
                        })
                    })
                })
            })
            .await
            .inspect_err(|&reason| error!(height, reason, "application.apply.reject"))
        else {
            return Ok(None);
        };

        // Settle the body and append its indexed history entries, taking the
        // transaction-history floor from the start of the header's transaction range.
        let (state_batch, transaction_batch) = batches;
        let batches = match apply_prepared_body::<E, H, St>(
            state_batch,
            transaction_batch,
            mmr::Location::new(block.header.transactions_range.start()),
            body,
            digests,
            strategy,
        )
        .await
        {
            Ok(batches) => batches,
            Err(ExecutionError::Invalid(reason)) => {
                error!(height, reason, "application.apply.reject");
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if batches.0.root() != block.header.state_root {
            error!(
                height,
                reason = "state_root_mismatch",
                "application.apply.reject"
            );
            return Ok(None);
        }
        // The sync targets bind both database roots and ranges, including the ordered
        // transaction-history entries. Identical balances and nonces can result from a different
        // sequence of payments, so checking the state root alone would accept a changed body.
        let targets = Self::sync_targets(block);
        if !<<Self as CApplication<E>>::Databases as DatabaseSet<E>>::matches_sync_targets(
            &batches, &targets,
        ) {
            error!(
                height,
                reason = "execution_commitment_mismatch",
                "application.apply.reject"
            );
            return Ok(None);
        }
        Ok(Some(batches))
    }
}
