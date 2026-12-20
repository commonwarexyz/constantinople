//! Consensus-facing application integration.
//!
//! This module is the boundary between consensus and the application state
//! transition. Consensus supplies candidate or certified block bodies; the
//! application prepares those bodies into account transfers, executes them
//! against QMDB-backed state, appends transaction-history entries, and returns
//! the commitments consensus proposes, verifies, or applies.
//!
//! Account execution is based on block-start state. A sender spends only the
//! balance it had at the start of the block, and credits created by the same
//! block cannot fund later debits in that block. What a body changes therefore
//! follows from its transfers alone, so verification plans the body with
//! `commonware_glue::transfers` before reading any account, then settles the
//! loaded accounts all or nothing.
//!
//! The plan holds each account the body touches once, with its debit and credit
//! sums and its position and history-count effects in block order. Each account is
//! loaded once, settled once, and written once. If any position is refused, any debit
//! exceeds its account's starting balance, or any final balance or history count
//! overflows, the whole block body is invalid and no partial state is applied.
//! A proposer instead selects its body one candidate at a time, dropping each
//! that cannot settle, so the body it proposes settles under the verifier's plan.
//!
//! Touched accounts are staged out of the unordered state QMDB in one read,
//! and final account values are recorded as one slot per staged read, so
//! merkleization reuses each key's resolved location. The state commitment
//! depends on the final key/value set. Transaction history is append-only, so
//! indexed transaction entries are appended in block order. Their indices are
//! derived from settled account counts, counting each distinct sender and
//! recipient once per transaction.

use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, Metrics, Spawner, Storage,
    telemetry::metrics::{Counter, MetricsExt},
};
use commonware_storage::{mmr, qmdb::current::proof::OpsRootWitness};
use commonware_utils::{Participant, ordered::Set};
use constantinople_auth::{approval::Committee, local::VALIDATORS};
use constantinople_primitives::{SealedBlock, approval::Fallback};
use std::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

mod body;
mod db;
mod execution;
mod genesis;
mod glue;
mod history;
mod lifecycle;
#[cfg(test)]
mod tests;
mod time;

pub use db::{
    DatabaseReaders, Databases, StateBatch, StateDatabase, StateOperation, StateSlots, StateStaged,
    StateSyncTarget, TransactionDatabase, TransactionHistoryDb, TransactionHistoryOperation,
    TransactionHistoryTarget,
};
pub use execution::{compute, prepare_signed};
pub use genesis::{genesis_block, genesis_block_with_parent};

type FinalizedHookFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Whether a proposal build ends after a selection round that keeps every candidate. A build
/// otherwise asks the mempool once more. Each application reads this when it is created.
static PROPOSE_SKIP_FINAL_REFILL: AtomicBool = AtomicBool::new(false);

/// Sets whether proposal builds skip the refill after a round that drops nothing. Call before
/// the engine creates its application.
pub fn set_propose_skip_final_refill(enabled: bool) {
    PROPOSE_SKIP_FINAL_REFILL.store(enabled, Ordering::Relaxed);
}

/// Exact operation range captured from one finalized QMDB batch.
pub struct FinalizedRange<D, Op>
where
    D: Digest,
{
    /// Inclusive operation location where this batch starts.
    pub start: mmr::Location,
    /// Exclusive operation location where this batch ends.
    pub end: mmr::Location,
    /// Operation-log root after applying this batch.
    pub root: D,
    /// Prefix frontier in MMR pin order.
    pub pinned_nodes: Vec<D>,
    /// Exact operations introduced by the batch.
    pub operations: Arc<Vec<Op>>,
}

/// Changes to the current-state bitmap and grafted nodes, captured before apply.
#[derive(Clone, Debug)]
pub struct StateBoundary<D: Digest> {
    pub root: D,
    pub witness: OpsRootWitness<mmr::Family, D>,
    pub pruned_chunks: u64,
    pub chunks: Vec<(u64, [u8; 32])>,
    pub grafted_nodes: Vec<(mmr::Position, D)>,
}

impl<D: Digest> StateBoundary<D> {
    pub fn capture<H: Hasher<Digest = D>, S: Strategy>(
        batch: &commonware_storage::qmdb::current::batch::MerkleizedBatch<
            mmr::Family,
            H,
            commonware_storage::qmdb::any::unordered::fixed::Update<
                constantinople_primitives::AccountKey,
                constantinople_primitives::Account,
            >,
            32,
            S,
        >,
    ) -> Self {
        Self {
            root: batch.root(),
            witness: batch.ops_root_witness().clone(),
            pruned_chunks: batch.pruned_chunks(),
            chunks: batch.chunks(),
            grafted_nodes: batch.grafted_nodes(),
        }
    }
}

/// Finalized operation artifacts for both application databases.
pub struct FinalizedArtifacts<H>
where
    H: Hasher,
{
    /// Account-state operation range.
    pub state: FinalizedRange<H::Digest, StateOperation>,
    /// Current-state authentication changes from the same account-state batch.
    pub state_boundary: StateBoundary<H::Digest>,
    /// Transaction-history operation range.
    pub transactions: FinalizedRange<H::Digest, TransactionHistoryOperation<H>>,
}

pub type FinalizedHookFn<C, H, P> = Arc<
    dyn Fn(Arc<SealedBlock<C, P, H>>, FinalizedArtifacts<H>) -> FinalizedHookFuture + Send + Sync,
>;

/// Transaction-history operation range captured from one finalized block.
pub type FinalizedTransactions<H> =
    FinalizedRange<<H as Hasher>::Digest, TransactionHistoryOperation<H>>;

/// Observes a finalized block with the transaction-history range it appended.
///
/// The hook runs on the finalization path and must return without waiting. It is skipped for a
/// block whose range could not be captured.
pub type FinalizedTransactionsHookFn<C, H, P> =
    Arc<dyn Fn(Arc<SealedBlock<C, P, H>>, FinalizedTransactions<H>) + Send + Sync>;
type Result<T> = core::result::Result<T, &'static str>;

const INVALID_SIGNATURE: &str = "invalid signature";
const INVALID_APPROVAL: &str = "invalid MAC approval";
const MALFORMED_TRANSACTION: &str = "malformed transaction";
const STATIC_INVALID_TRANSACTION: &str = "statically invalid transaction";

struct MacAuthorization<P> {
    committee: Arc<Committee>,
    participants: Set<P>,
}

/// Core Constantinople application.
pub struct Application<E, H, C, S, P, I, St>
where
    H: Hasher,
    E: Storage + Clock + Metrics + Spawner,
    C: Digest,
    P: PublicKey,
    St: Strategy,
{
    strategy: St,
    genesis_leader: P,
    checkpoints: Arc<[constantinople_primitives::epoch::Checkpoint]>,
    genesis_parent: C,
    transaction_namespace: &'static [u8],
    genesis_state_target: StateSyncTarget<H::Digest>,
    genesis_transactions_target: TransactionHistoryTarget<H::Digest>,
    proposed_transactions: Counter,
    mac: Option<Arc<MacAuthorization<P>>>,
    coded_macs: Option<Arc<Fallback>>,
    /// Whether a proposal build ends after a selection round that keeps every candidate.
    skip_final_refill: bool,
    _marker: PhantomData<(E, C, S, I)>,
}

impl<E, H, C, S, P, I, St> Clone for Application<E, H, C, S, P, I, St>
where
    H: Hasher,
    E: Storage + Clock + Metrics + Spawner,
    C: Digest,
    P: PublicKey,
    P: Clone,
    St: Strategy,
{
    fn clone(&self) -> Self {
        Self {
            strategy: self.strategy.clone(),
            genesis_leader: self.genesis_leader.clone(),
            checkpoints: self.checkpoints.clone(),
            genesis_parent: self.genesis_parent,
            transaction_namespace: self.transaction_namespace,
            genesis_state_target: self.genesis_state_target.clone(),
            genesis_transactions_target: self.genesis_transactions_target.clone(),
            proposed_transactions: self.proposed_transactions.clone(),
            mac: self.mac.clone(),
            coded_macs: self.coded_macs.clone(),
            skip_final_refill: self.skip_final_refill,
            _marker: PhantomData,
        }
    }
}

impl<E, H, C, S, P, I, St> Application<E, H, C, S, P, I, St>
where
    H: Hasher,
    E: Storage + Clock + Metrics + Spawner,
    C: Digest,
    P: PublicKey,
    St: Strategy,
{
    /// Creates an application.
    pub fn new(
        context: impl Metrics,
        strategy: St,
        genesis_leader: P,
        genesis_parent: C,
        transaction_namespace: &'static [u8],
        genesis_state_target: StateSyncTarget<H::Digest>,
        genesis_transactions_target: TransactionHistoryTarget<H::Digest>,
    ) -> Self {
        let proposed_transactions = context.counter(
            "proposed_transactions",
            "The number of transactions proposed into blocks",
        );

        Self {
            strategy,
            genesis_leader,
            checkpoints: Arc::default(),
            genesis_parent,
            transaction_namespace,
            genesis_state_target,
            genesis_transactions_target,
            proposed_transactions,
            mac: None,
            coded_macs: None,
            skip_final_refill: PROPOSE_SKIP_FINAL_REFILL.load(Ordering::Relaxed),
            _marker: PhantomData,
        }
    }

    /// Installs the ordered voting commitments the validator received at bootstrap.
    pub fn with_checkpoints(
        mut self,
        checkpoints: Arc<[constantinople_primitives::epoch::Checkpoint]>,
    ) -> Self {
        self.checkpoints = checkpoints;
        self
    }

    /// Enables verification of MAC approvals using the consensus roster's ordinal order.
    ///
    /// # Panics
    ///
    /// Panics if the roster does not contain the MAC committee's 50 participants.
    pub fn with_mac(mut self, committee: Arc<Committee>, participants: Set<P>) -> Self {
        assert_eq!(participants.len(), VALIDATORS, "invalid MAC roster size");
        self.mac = Some(Arc::new(MacAuthorization {
            committee,
            participants,
        }));
        self
    }

    /// Enables bare MAC candidates in a distinct consensus namespace.
    ///
    /// Bare MAC candidate verification checks transaction structure, WOTS+C signatures, and
    /// execution. Before signing a Notarize vote for a bare MAC candidate, every non-leader voter
    /// must use the caller's outer gate to authenticate 41 passing reports per bare mode for the
    /// exact full block. The caller also owns durable local signing. The caller may irreversibly
    /// enable detached certificates for either mode in new local proposals. Candidate verification
    /// accepts both formats for either mode throughout the switch.
    ///
    /// # Panics
    ///
    /// Panics unless called after [`Self::with_mac`].
    pub fn with_coded_macs(mut self, fallback: Arc<Fallback>) -> Self {
        assert!(self.mac.is_some(), "coded MACs require a MAC committee");
        self.coded_macs = Some(fallback);
        self
    }

    fn mac_proposer(&self, leader: &P) -> Option<(Arc<Committee>, Participant)> {
        let mac = self.mac.as_ref()?;
        let index = mac.participants.position(leader)?;
        Some((Arc::clone(&mac.committee), Participant::from_usize(index)))
    }
}

fn invalid(reason: &str) -> commonware_glue::stateful::ExecutionError {
    commonware_glue::stateful::ExecutionError::Invalid(reason.into())
}

fn reject_verify(height: u64, reason: &str) {
    tracing::warn!(height, reason, "application.verify.reject");
}
