//! Mempool webserver actor.
//!
//! Owns byte-bounded foreground and background FIFO pools. Receives
//! batch submissions from HTTP handlers and serves proposals to the
//! consensus layer via the [`Mailbox`].

use super::{
    AccountReader, ActorReceiver, Admission, Mailbox, http,
    mailbox::{Message, SubmissionLane},
};
use crate::Candidate;
use ahash::{AHashMap, AHashSet};
use commonware_codec::EncodeSize;
use commonware_consensus::marshal::Update;
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_parallel::Strategy;
use commonware_runtime::{ContextCell, Handle, Metrics, Spawner, spawn_cell};
use commonware_utils::{Acknowledgement, channel::fallible::OneshotExt};
use constantinople_primitives::{Outcomes, PublicKeyCache};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fmt::Display,
    hash::Hash,
    sync::{Arc, OnceLock},
};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tracing::warn;

const MAX_STATUS_ENTRIES: usize = 1_000_000;

/// Number of times a transaction authenticated by tags returns to the pool
/// after a proposal that carried it did not reach a finalized block.
///
/// Its tags are of use to this validator only, so its sender cannot hand it to
/// another one the way a relayer does with a signed transaction.
const MAX_TAGGED_RETURNS: u8 = 3;

/// Shared cell that lets the mempool answer account lookups once the
/// validator's state database is attached. The cell is populated after engine
/// startup; HTTP handlers return 503 until then.
pub type AccountReaderCell = Arc<OnceLock<Arc<dyn AccountReader>>>;

/// Outcome of a submitted batch, delivered when the result is known.
///
/// Submitters already know their batch's digests, so partial finalization
/// reports counts rather than digest lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TxStatus {
    /// Every transaction of the batch was finalized and applied. `height` is
    /// the block that lists the last of them.
    Finalized { height: u64 },
    /// Some transactions of the batch were finalized and applied. The others
    /// were filtered: they were not applied, or never reached a finalized
    /// block.
    PartiallyFinalized {
        height: u64,
        included: u64,
        filtered: u64,
    },
    /// No transaction of the batch was applied, and the finalized block at
    /// `height` lists at least one of them: too few validators approved its
    /// tags, or it could not apply.
    Rejected { height: u64 },
    /// No transaction of the batch reached a finalized block.
    Dropped,
}

/// Latest known status for a submitted batch, as served by the status API.
///
/// Fully finalized, dropped, and accepted batches are described by the status
/// alone (the submitter knows which digests it sent); only partial
/// finalization carries hex-encoded digest lists, so callers can tell which
/// transactions landed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BatchStatus {
    /// The batch is accepted by this validator but has not resolved yet.
    Accepted,
    /// Every transaction of the batch was finalized and applied.
    Finalized { height: u64 },
    /// Some transactions of the batch were finalized and applied, the others
    /// were filtered.
    PartiallyFinalized {
        height: u64,
        included: Vec<String>,
        filtered: Vec<String>,
    },
    /// No transaction of the batch was applied, and a finalized block lists at
    /// least one of them.
    Rejected { height: u64 },
    /// No transaction of the batch reached a finalized block.
    Dropped,
}

/// Actor-internal batch status.
///
/// Digests stay raw so the actor's bookkeeping never formats hex strings;
/// [`StoredBatchStatus::to_wire`] converts at the HTTP boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StoredBatchStatus<D> {
    Accepted,
    Finalized {
        height: u64,
    },
    PartiallyFinalized {
        height: u64,
        included: Vec<D>,
        filtered: Vec<D>,
    },
    Rejected {
        height: u64,
    },
    Dropped,
}

impl<D: Display> StoredBatchStatus<D> {
    /// Converts to the wire form, hex-encoding any digest lists.
    pub(super) fn to_wire(&self) -> BatchStatus {
        match self {
            Self::Accepted => BatchStatus::Accepted,
            Self::Finalized { height } => BatchStatus::Finalized { height: *height },
            Self::PartiallyFinalized {
                height,
                included,
                filtered,
            } => BatchStatus::PartiallyFinalized {
                height: *height,
                included: included.iter().map(ToString::to_string).collect(),
                filtered: filtered.iter().map(ToString::to_string).collect(),
            },
            Self::Rejected { height } => BatchStatus::Rejected { height: *height },
            Self::Dropped => BatchStatus::Dropped,
        }
    }

    pub(super) const fn digest_list_len(&self) -> Option<usize> {
        match self {
            Self::PartiallyFinalized {
                included, filtered, ..
            } => Some(included.len().saturating_add(filtered.len())),
            _ => None,
        }
    }
}

/// Mempool actor configuration.
pub struct Config<St: Strategy> {
    /// Maximum total bytes the pool will hold. Must exceed `max_propose_bytes`.
    pub max_pool_bytes: usize,
    /// Maximum encoded signed transaction bytes per proposal and admitted batch.
    /// Callers must reserve block framing from their encoded-block budget
    /// before setting this limit.
    pub max_propose_bytes: usize,
    /// Transaction signing namespace used for signature verification.
    pub namespace: &'static [u8],
    /// Number of finalized blocks to wait before marking a proposed
    /// batch as [`TxStatus::Dropped`].
    pub drop_grace_blocks: u64,
    /// Parallel execution strategy for ingress batch verification (decoding,
    /// seal hashing, batch signature verification), finalized-block digest
    /// extraction and block release in the actor, and hex-encoding digest
    /// lists for status responses.
    pub strategy: St,
    /// Shared cache of decompressed transaction public keys.
    pub public_key_cache: PublicKeyCache,
    /// What this validator needs to admit transactions authenticated by tags.
    /// Without it, the validator admits signed transactions only.
    pub admission: Option<Admission>,
}

/// A batch of transactions waiting in the pool.
struct PoolEntry<H: Hasher> {
    transactions: Vec<Candidate<H>>,
    total_bytes: usize,
}

struct PoolLane<H: Hasher> {
    entries: VecDeque<PoolEntry<H>>,
    bytes: usize,
}

impl<H: Hasher> PoolLane<H> {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
        }
    }
}

/// A batch proposed at a given height.
struct ProposedBatch<D> {
    height: u64,
    digests: Vec<D>,
}

#[derive(Clone, Copy)]
enum DigestOutcome {
    /// Listed in the finalized block at `height` and applied.
    Finalized { height: u64 },
    /// Listed in the finalized block at `height` and not applied.
    Rejected { height: u64 },
    /// Not listed in a finalized block.
    Dropped,
}

/// A proposed transaction authenticated by tags, kept until its outcome is
/// known in case it has to return to the pool.
struct Tagged<H: Hasher> {
    candidate: Candidate<H>,
    /// Times the transaction returned to the pool.
    returns: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IngestStatus {
    Accepted,
    Dropped,
}

const fn ingest_status_from_batch<D>(status: &StoredBatchStatus<D>) -> IngestStatus {
    match status {
        StoredBatchStatus::Accepted | StoredBatchStatus::Finalized { .. } => IngestStatus::Accepted,
        StoredBatchStatus::PartiallyFinalized { .. }
        | StoredBatchStatus::Rejected { .. }
        | StoredBatchStatus::Dropped => IngestStatus::Dropped,
    }
}

#[cfg(test)]
fn status_for_finalized_block<D>(
    height: u64,
    digests: &[D],
    finalized: &AHashSet<D>,
) -> Option<TxStatus>
where
    D: Copy + Eq + Hash,
{
    let mut included = 0;
    let mut filtered = 0;

    for digest in digests {
        if finalized.contains(digest) {
            included += 1;
        } else {
            filtered += 1;
        }
    }

    if included == 0 {
        return None;
    }

    if filtered == 0 {
        return Some(TxStatus::Finalized { height });
    }

    Some(TxStatus::PartiallyFinalized {
        height,
        included,
        filtered,
    })
}

fn batch_status_from_outcomes<D>(
    digests: &[D],
    outcomes: &AHashMap<D, DigestOutcome>,
) -> Option<StoredBatchStatus<D>>
where
    D: Copy + Eq + Hash,
{
    let mut included = Vec::new();
    let mut filtered = Vec::new();
    let mut finalized_height = 0;
    let mut rejected_height = None;

    for digest in digests {
        match outcomes.get(digest) {
            Some(DigestOutcome::Finalized { height }) => {
                finalized_height = finalized_height.max(*height);
                included.push(*digest);
            }
            Some(DigestOutcome::Rejected { height }) => {
                rejected_height = rejected_height.max(Some(*height));
                filtered.push(*digest);
            }
            Some(DigestOutcome::Dropped) => filtered.push(*digest),
            None => return None,
        }
    }

    if included.is_empty() {
        return Some(
            rejected_height.map_or(StoredBatchStatus::Dropped, |height| {
                StoredBatchStatus::Rejected { height }
            }),
        );
    }

    if filtered.is_empty() {
        return Some(StoredBatchStatus::Finalized {
            height: finalized_height,
        });
    }

    Some(StoredBatchStatus::PartiallyFinalized {
        height: finalized_height,
        included,
        filtered,
    })
}

const fn tx_status_from_batch<D>(status: &StoredBatchStatus<D>) -> Option<TxStatus> {
    match status {
        StoredBatchStatus::Accepted => None,
        StoredBatchStatus::Finalized { height } => Some(TxStatus::Finalized { height: *height }),
        StoredBatchStatus::PartiallyFinalized {
            height,
            included,
            filtered,
        } => Some(TxStatus::PartiallyFinalized {
            height: *height,
            included: included.len() as u64,
            filtered: filtered.len() as u64,
        }),
        StoredBatchStatus::Rejected { height } => Some(TxStatus::Rejected { height: *height }),
        StoredBatchStatus::Dropped => Some(TxStatus::Dropped),
    }
}

fn remember_status<D>(
    statuses: &mut AHashMap<Arc<str>, StoredBatchStatus<D>>,
    status_order: &mut VecDeque<Arc<str>>,
    batch_id: Arc<str>,
    status: StoredBatchStatus<D>,
) -> Vec<Arc<str>> {
    if !statuses.contains_key(&batch_id) {
        status_order.push_back(Arc::clone(&batch_id));
    }
    statuses.insert(batch_id, status);

    let mut expired = Vec::new();
    while statuses.len() > MAX_STATUS_ENTRIES {
        let Some(expired_batch_id) = status_order.pop_front() else {
            break;
        };
        statuses.remove(&expired_batch_id);
        expired.push(expired_batch_id);
    }
    expired
}

fn send_pending_waiters<D>(
    pending_waiters: &mut AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>>,
    batch_id: &str,
    status: &StoredBatchStatus<D>,
) {
    let Some(status) = tx_status_from_batch(status) else {
        return;
    };
    let Some(waiters) = pending_waiters.remove(batch_id) else {
        return;
    };
    for waiter in waiters {
        let _ = waiter.send(status);
    }
}

fn watch_batch<D>(batch_id: &Arc<str>, digests: &[D], watchers: &mut AHashMap<D, Vec<Arc<str>>>)
where
    D: Copy + Eq + Hash,
{
    let mut seen: AHashSet<D> = AHashSet::new();
    for digest in digests {
        if !seen.insert(*digest) {
            continue;
        }
        watchers
            .entry(*digest)
            .or_default()
            .push(Arc::clone(batch_id));
    }
}

fn forget_batch<D>(
    batch_id: &str,
    batch_digests: &mut AHashMap<Arc<str>, Vec<D>>,
    watchers: &mut AHashMap<D, Vec<Arc<str>>>,
    outcomes: &mut AHashMap<D, DigestOutcome>,
    pending_waiters: &mut AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>>,
) where
    D: Copy + Eq + Hash,
{
    pending_waiters.remove(batch_id);
    let Some(digests) = batch_digests.remove(batch_id) else {
        return;
    };

    let mut seen: AHashSet<D> = AHashSet::new();
    for digest in digests {
        if !seen.insert(digest) {
            continue;
        }
        let Some(batch_ids) = watchers.get_mut(&digest) else {
            continue;
        };
        batch_ids.retain(|known| known.as_ref() != batch_id);
        if batch_ids.is_empty() {
            watchers.remove(&digest);
            outcomes.remove(&digest);
        }
    }
}

fn forget_expired_batches<D>(
    expired: Vec<Arc<str>>,
    batch_digests: &mut AHashMap<Arc<str>, Vec<D>>,
    watchers: &mut AHashMap<D, Vec<Arc<str>>>,
    outcomes: &mut AHashMap<D, DigestOutcome>,
    pending_waiters: &mut AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>>,
) where
    D: Copy + Eq + Hash,
{
    for batch_id in expired {
        forget_batch(
            &batch_id,
            batch_digests,
            watchers,
            outcomes,
            pending_waiters,
        );
    }
}

fn watched_batches_for<D>(
    digests: &[D],
    watchers: &AHashMap<D, Vec<Arc<str>>>,
) -> AHashSet<Arc<str>>
where
    D: Copy + Eq + Hash,
{
    let mut affected: AHashSet<Arc<str>> = AHashSet::new();
    for digest in digests {
        let Some(batch_ids) = watchers.get(digest) else {
            continue;
        };
        affected.extend(batch_ids.iter().cloned());
    }
    affected
}

/// Pops pool entries for a proposal at `height`, recording each served batch.
///
/// `filled` counts encoded signed transaction bytes already selected.
/// Initial selections and refills both stay within the remaining budget.
fn pop_lane_proposal<H>(
    pool: &mut PoolLane<H>,
    proposed: &mut VecDeque<ProposedBatch<H::Digest>>,
    height: u64,
    filled: usize,
    max_propose_bytes: usize,
) -> (Vec<Candidate<H>>, usize)
where
    H: Hasher,
{
    let budget = max_propose_bytes.saturating_sub(filled);
    let mut batch_txs = Vec::new();
    let mut batch_bytes = 0;

    while let Some(entry) = pool.entries.front() {
        if entry.total_bytes > budget - batch_bytes {
            break;
        }
        let entry = pool.entries.pop_front().expect("front was Some");
        pool.bytes -= entry.total_bytes;
        batch_bytes += entry.total_bytes;
        let mut digests = Vec::with_capacity(entry.transactions.len());
        for candidate in &entry.transactions {
            digests.push(*candidate.transaction.message_digest());
        }
        proposed.push_back(ProposedBatch { height, digests });
        batch_txs.extend(entry.transactions);
    }
    (batch_txs, batch_bytes)
}

fn pop_proposal<H>(
    foreground_pool: &mut PoolLane<H>,
    background_pool: &mut PoolLane<H>,
    proposed: &mut VecDeque<ProposedBatch<H::Digest>>,
    height: u64,
    filled: usize,
    max_propose_bytes: usize,
) -> Vec<Candidate<H>>
where
    H: Hasher,
{
    let (mut transactions, foreground_bytes) =
        pop_lane_proposal(foreground_pool, proposed, height, filled, max_propose_bytes);
    let (background_transactions, _) = pop_lane_proposal(
        background_pool,
        proposed,
        height,
        filled.saturating_add(foreground_bytes),
        max_propose_bytes,
    );
    transactions.extend(background_transactions);
    transactions
}

/// Copies of the transactions of `proposal` that are authenticated by tags, in
/// the order proposed.
///
/// A proposal hands its transactions over, and one that is authenticated by
/// tags may have to return to the pool, so the pool keeps a copy of it. The
/// copies are made on `strategy`: a large proposal has tens of thousands, and
/// the proposer is waiting.
fn tagged_copies<H, St>(strategy: &St, proposal: &[Candidate<H>]) -> Vec<Candidate<H>>
where
    H: Hasher,
    St: Strategy,
{
    strategy.map_collect_vec(
        proposal
            .iter()
            .filter(|candidate| candidate.authenticator.is_some()),
        Candidate::clone,
    )
}

/// Keeps `copies` of proposed transactions until their outcome is known.
///
/// A transaction that is proposed again after it returned to the pool is
/// already kept, and the number of times it returned stands.
fn keep_tagged<H: Hasher>(tagged: &mut AHashMap<H::Digest, Tagged<H>>, copies: Vec<Candidate<H>>) {
    tagged.reserve(copies.len());
    for candidate in copies {
        tagged
            .entry(*candidate.transaction.message_digest())
            .or_insert(Tagged {
                candidate,
                returns: 0,
            });
    }
}

/// Applies the outcomes of one finalized block's transactions to the
/// outstanding proposed batches, recording per-digest outcomes and pruning
/// `known_digests`.
///
/// `height` is the block that lists the transactions. `applied` holds those
/// that were applied and `rejected` those that were not: both are final.
///
/// A partial match does not prove the unmatched digests are dead: a
/// speculative reuse can split one selection across two finalized blocks (the
/// filtered digests land in the parent, the remainder in the next block this
/// node proposes). The remainder stays outstanding until its own block is
/// reported or the grace window expires.
///
/// A digest that expires is dropped, unless `returns` says it goes back to the
/// pool: it then keeps its place in `known_digests` and gets no outcome.
///
/// Returns the batch ids whose digests gained outcomes, for terminal-status
/// resolution by the caller, and the digests that go back to the pool.
#[allow(clippy::too_many_arguments)]
fn resolve_proposed_batches<D>(
    proposed: &mut VecDeque<ProposedBatch<D>>,
    applied: &AHashSet<D>,
    rejected: &AHashSet<D>,
    height: u64,
    drop_grace_blocks: u64,
    known_digests: &mut AHashSet<D>,
    digest_outcomes: &mut AHashMap<D, DigestOutcome>,
    digest_watchers: &AHashMap<D, Vec<Arc<str>>>,
    returns: impl Fn(&D) -> bool,
) -> (AHashSet<Arc<str>>, Vec<D>)
where
    D: Copy + Eq + Hash,
{
    let mut affected: AHashSet<Arc<str>> = AHashSet::new();
    let mut returned = Vec::new();
    let mut remaining = VecDeque::new();
    for batch in proposed.drain(..) {
        let expired = height >= batch.height + drop_grace_blocks;
        let any_listed = batch
            .digests
            .iter()
            .any(|digest| applied.contains(digest) || rejected.contains(digest));
        if !any_listed && !expired {
            remaining.push_back(batch);
            continue;
        }

        affected.extend(watched_batches_for(&batch.digests, digest_watchers));
        let mut outstanding = Vec::new();
        for digest in &batch.digests {
            let outcome = if applied.contains(digest) {
                DigestOutcome::Finalized { height }
            } else if rejected.contains(digest) {
                DigestOutcome::Rejected { height }
            } else if !expired {
                outstanding.push(*digest);
                continue;
            } else if returns(digest) {
                returned.push(*digest);
                continue;
            } else {
                DigestOutcome::Dropped
            };
            digest_outcomes.insert(*digest, outcome);
            known_digests.remove(digest);
        }
        if !outstanding.is_empty() {
            remaining.push_back(ProposedBatch {
                height: batch.height,
                digests: outstanding,
            });
        }
    }
    *proposed = remaining;
    (affected, returned)
}

/// Splits the transactions of the last finalized block into those the block at
/// `height` reports as applied and those it reports as not applied.
///
/// `included` holds the last block's height and its transactions' digests in
/// block order. Both sets are empty if the two blocks are not consecutive.
fn executed<D>(
    included: Option<(u64, Vec<D>)>,
    height: u64,
    outcomes: &Outcomes,
) -> (AHashSet<D>, AHashSet<D>)
where
    D: Copy + Eq + Hash,
{
    let mut applied = AHashSet::new();
    let mut rejected = AHashSet::new();
    if let Some((parent, listed)) = included
        && parent + 1 == height
        && listed.len() as u64 == outcomes.len()
    {
        for (position, digest) in listed.into_iter().enumerate() {
            if outcomes.get(position as u64) {
                applied.insert(digest);
            } else {
                rejected.insert(digest);
            }
        }
    }
    (applied, rejected)
}

fn resolve_batch_if_terminal<D>(
    batch_id: &Arc<str>,
    statuses: &mut AHashMap<Arc<str>, StoredBatchStatus<D>>,
    status_order: &mut VecDeque<Arc<str>>,
    batch_digests: &mut AHashMap<Arc<str>, Vec<D>>,
    digest_watchers: &mut AHashMap<D, Vec<Arc<str>>>,
    digest_outcomes: &mut AHashMap<D, DigestOutcome>,
    pending_waiters: &mut AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>>,
) where
    D: Copy + Eq + Hash,
{
    let Some(digests) = batch_digests.get(batch_id.as_ref()) else {
        return;
    };
    let Some(status) = batch_status_from_outcomes(digests, digest_outcomes) else {
        return;
    };

    let expired = remember_status(statuses, status_order, Arc::clone(batch_id), status);
    if let Some(status) = statuses.get(batch_id.as_ref()) {
        send_pending_waiters(pending_waiters, batch_id.as_ref(), status);
    }
    forget_batch(
        batch_id.as_ref(),
        batch_digests,
        digest_watchers,
        digest_outcomes,
        pending_waiters,
    );
    forget_expired_batches(
        expired,
        batch_digests,
        digest_watchers,
        digest_outcomes,
        pending_waiters,
    );
}

fn new_transactions<H>(
    transactions: Vec<Candidate<H>>,
    known_digests: &mut AHashSet<H::Digest>,
) -> Vec<Candidate<H>>
where
    H: Hasher,
    H::Digest: Copy + Eq + Hash,
{
    let mut accepted = Vec::with_capacity(transactions.len());
    for transaction in transactions {
        if !known_digests.insert(*transaction.transaction.message_digest()) {
            continue;
        }
        accepted.push(transaction);
    }
    accepted
}

fn remove_known_digests<H>(transactions: &[Candidate<H>], known_digests: &mut AHashSet<H::Digest>)
where
    H: Hasher,
    H::Digest: Eq + Hash,
{
    for transaction in transactions {
        known_digests.remove(transaction.transaction.message_digest());
    }
}

fn total_bytes_for<H>(transactions: &[Candidate<H>]) -> usize
where
    H: Hasher,
{
    transactions
        .iter()
        .map(|candidate| candidate.transaction.encode_size())
        .sum()
}

fn can_admit_submission(
    lane: SubmissionLane,
    foreground_pool_bytes: usize,
    background_pool_bytes: usize,
    batch_bytes: usize,
    max_pool_bytes: usize,
    max_propose_bytes: usize,
) -> bool {
    if batch_bytes > max_propose_bytes {
        return false;
    }

    let Some(total_bytes) = foreground_pool_bytes
        .checked_add(background_pool_bytes)
        .and_then(|total| total.checked_add(batch_bytes))
    else {
        return false;
    };
    if total_bytes > max_pool_bytes {
        return false;
    }

    match lane {
        SubmissionLane::Foreground => true,
        SubmissionLane::Background => background_pool_bytes
            .checked_add(batch_bytes)
            .is_some_and(|bytes| bytes <= max_pool_bytes.saturating_sub(max_propose_bytes)),
    }
}

/// The mempool actor.
///
/// Create via [`Actor::new`], which consumes the receiver half of a mailbox
/// created by [`Mailbox::channel`](super::Mailbox::channel). Call
/// [`Actor::start`] to spawn the event loop and HTTP server on the runtime.
pub struct Actor<E, C, P, H, St>
where
    E: Spawner,
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    context: ContextCell<E>,
    mailbox: Mailbox<C, P, H>,
    rx: mpsc::Receiver<Message<C, P, H>>,
    foreground_pool: PoolLane<H>,
    background_pool: PoolLane<H>,
    max_pool_bytes: usize,
    max_propose_bytes: usize,
    namespace: &'static [u8],
    drop_grace_blocks: u64,
    strategy: St,
    public_key_cache: PublicKeyCache,
    admission: Option<Admission>,
    account_reader: AccountReaderCell,
}

impl<E, C, P, H, St> Actor<E, C, P, H, St>
where
    E: Spawner + Metrics,
    C: Digest,
    P: PublicKey,
    H: Hasher,
    H::Digest: Eq + Hash,
    St: Strategy,
{
    /// Creates a new mempool actor.
    ///
    /// `mailbox` is the handle previously paired with `receiver` by
    /// [`Mailbox::channel`](super::Mailbox::channel). `account_reader` is a
    /// shared cell populated once the validator's state database is attached;
    /// HTTP account lookups return `503 Service Unavailable` while it is
    /// empty.
    pub fn new(
        context: E,
        config: Config<St>,
        mailbox: Mailbox<C, P, H>,
        receiver: ActorReceiver<C, P, H>,
        account_reader: AccountReaderCell,
    ) -> Self {
        assert!(
            config.max_pool_bytes > config.max_propose_bytes,
            "pool must leave capacity for background submissions"
        );
        Self {
            context: ContextCell::new(context),
            mailbox,
            rx: receiver.rx,
            foreground_pool: PoolLane::new(),
            background_pool: PoolLane::new(),
            max_pool_bytes: config.max_pool_bytes,
            max_propose_bytes: config.max_propose_bytes,
            namespace: config.namespace,
            drop_grace_blocks: config.drop_grace_blocks,
            strategy: config.strategy,
            public_key_cache: config.public_key_cache,
            admission: config.admission,
            account_reader,
        }
    }

    /// Spawns the actor event loop and HTTP server on the runtime.
    ///
    pub fn start(mut self, listener: tokio::net::TcpListener) -> Handle<()> {
        spawn_cell!(self.context, self.run(listener))
    }

    async fn run(self, listener: tokio::net::TcpListener) {
        let Self {
            context,
            mailbox,
            mut rx,
            mut foreground_pool,
            mut background_pool,
            max_pool_bytes,
            max_propose_bytes,
            namespace,
            drop_grace_blocks,
            strategy,
            public_key_cache,
            admission,
            account_reader,
        } = self;

        let app_state = Arc::new(http::AppState {
            mailbox,
            namespace,
            max_batch_bytes: max_propose_bytes,
            strategy: strategy.clone(),
            public_key_cache,
            admission: admission.map(http::Admitter::new),
            account_reader,
            ingress_permits: Arc::new(Semaphore::new(http::MAX_CONCURRENT_INGRESS)),
        });
        let app = http::router::<C, P, H, St>(app_state);
        let _http_handle = context.as_present().child("http").spawn(|_| async {
            let _ = axum::serve(listener, app).await;
        });

        let mut proposed: VecDeque<ProposedBatch<H::Digest>> = VecDeque::new();
        let mut statuses: AHashMap<Arc<str>, StoredBatchStatus<H::Digest>> = AHashMap::new();
        let mut status_order = VecDeque::new();
        let mut batch_digests: AHashMap<Arc<str>, Vec<H::Digest>> = AHashMap::new();
        let mut digest_watchers: AHashMap<H::Digest, Vec<Arc<str>>> = AHashMap::new();
        let mut digest_outcomes: AHashMap<H::Digest, DigestOutcome> = AHashMap::new();
        let mut pending_waiters: AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>> =
            AHashMap::new();
        let mut known_digests: AHashSet<H::Digest> = AHashSet::new();
        // Height and transaction digests of the last finalized block, kept
        // while this node has proposals outstanding: the next block says which
        // of them were applied.
        let mut included: Option<(u64, Vec<H::Digest>)> = None;
        // The proposed transactions authenticated by tags whose outcome is
        // not known yet.
        let mut tagged: AHashMap<H::Digest, Tagged<H>> = AHashMap::new();

        while let Some(message) = rx.recv().await {
            match message {
                Message::Submit {
                    lane,
                    batch_id,
                    digests,
                    transactions,
                    result,
                    ingest_result,
                } => {
                    let batch_id: Arc<str> = batch_id.into();
                    if let Some(status) = statuses.get(batch_id.as_ref()) {
                        if let Some(ingest_result) = ingest_result {
                            let _ = ingest_result.send(ingest_status_from_batch(status));
                        }
                        if let Some(result) = result {
                            if let Some(status) = tx_status_from_batch(status) {
                                let _ = result.send(status);
                            } else {
                                pending_waiters.entry(batch_id).or_default().push(result);
                            }
                        }
                        continue;
                    }

                    let transactions = new_transactions(transactions, &mut known_digests);
                    let total_bytes = total_bytes_for(&transactions);
                    if !transactions.is_empty()
                        && !can_admit_submission(
                            lane,
                            foreground_pool.bytes,
                            background_pool.bytes,
                            total_bytes,
                            max_pool_bytes,
                            max_propose_bytes,
                        )
                    {
                        remove_known_digests(&transactions, &mut known_digests);
                        if let Some(result) = result {
                            let _ = result.send(TxStatus::Dropped);
                        }
                        if let Some(ingest_result) = ingest_result {
                            let _ = ingest_result.send(IngestStatus::Dropped);
                        }
                        continue;
                    }

                    let expired = remember_status(
                        &mut statuses,
                        &mut status_order,
                        Arc::clone(&batch_id),
                        StoredBatchStatus::Accepted,
                    );
                    watch_batch(&batch_id, &digests, &mut digest_watchers);
                    batch_digests.insert(Arc::clone(&batch_id), digests);
                    forget_expired_batches(
                        expired,
                        &mut batch_digests,
                        &mut digest_watchers,
                        &mut digest_outcomes,
                        &mut pending_waiters,
                    );
                    if let Some(result) = result {
                        pending_waiters
                            .entry(Arc::clone(&batch_id))
                            .or_default()
                            .push(result);
                    }
                    if let Some(ingest_result) = ingest_result {
                        let _ = ingest_result.send(IngestStatus::Accepted);
                    }
                    if !transactions.is_empty() {
                        let entry = PoolEntry {
                            transactions,
                            total_bytes,
                        };
                        let pool = match lane {
                            SubmissionLane::Foreground => &mut foreground_pool,
                            SubmissionLane::Background => &mut background_pool,
                        };
                        pool.bytes += total_bytes;
                        pool.entries.push_back(entry);
                    }
                }
                Message::QueryStatus { batch_id, response } => {
                    let _ = response.send(statuses.get(batch_id.as_str()).cloned());
                }
                Message::Propose {
                    height,
                    filled,
                    response,
                } => {
                    let batch_txs = pop_proposal(
                        &mut foreground_pool,
                        &mut background_pool,
                        &mut proposed,
                        height,
                        filled,
                        max_propose_bytes,
                    );
                    // The proposer waits for this reply. The copies it must
                    // not lose are made on the pool, and they are filed only
                    // once the reply is on its way.
                    let copies = tagged_copies(&strategy, &batch_txs);
                    response.send_lossy(batch_txs);
                    keep_tagged(&mut tagged, copies);
                }
                Message::Report(Update::Block(block, acknowledgement)) => {
                    // Only this node's outstanding proposals consume the
                    // finalized-digest set (~1 in `participants` views), so
                    // the full-body decode is skipped otherwise. Adaptive
                    // scheduling may release a small block inline.
                    if proposed.is_empty() {
                        included = None;
                        let work_size = block.inner().body.len();
                        drop(strategy.spawn(work_size, move |_: St| drop(block)));
                        acknowledgement.acknowledge();
                        continue;
                    }

                    let height = block.inner().header.height;
                    let work_size = block.inner().body.len();

                    // Deriving the digests decodes any transaction the
                    // application has not already materialized. The strategy
                    // schedules that work and block release together, but may
                    // run small jobs inline.
                    let (digests, outcomes): (Vec<H::Digest>, _) = strategy
                        .spawn(work_size, move |_: St| {
                            let block = block.inner();
                            let digests = block
                                .body
                                .iter()
                                .filter_map(|tx| tx.get().map(|tx| *tx.message_digest()))
                                .collect();
                            (digests, block.outcomes.clone())
                        })
                        .await;

                    // A block's transactions execute with the next block, which
                    // carries one outcome bit for each. Only then is the fate
                    // of a listed transaction known: applied, or not (too few
                    // validators approved its tags, or it could not apply).
                    let (applied, rejected) = executed(included.take(), height, &outcomes);
                    included = Some((height, digests));

                    let (affected, returned) = resolve_proposed_batches(
                        &mut proposed,
                        &applied,
                        &rejected,
                        height.saturating_sub(1),
                        drop_grace_blocks,
                        &mut known_digests,
                        &mut digest_outcomes,
                        &digest_watchers,
                        |digest| {
                            tagged
                                .get(digest)
                                .is_some_and(|tagged| tagged.returns < MAX_TAGGED_RETURNS)
                        },
                    );

                    // A transaction authenticated by tags that was proposed
                    // and reached no finalized block goes back to the head of
                    // the pool, each as its own entry so that it fits wherever
                    // it fitted before.
                    for digest in returned.into_iter().rev() {
                        let Some(tagged) = tagged.get_mut(&digest) else {
                            continue;
                        };
                        tagged.returns += 1;
                        let transactions = vec![tagged.candidate.clone()];
                        let total_bytes = total_bytes_for(&transactions);
                        foreground_pool.bytes += total_bytes;
                        foreground_pool.entries.push_front(PoolEntry {
                            transactions,
                            total_bytes,
                        });
                    }
                    tagged.retain(|digest, _| known_digests.contains(digest));

                    for batch_id in affected {
                        resolve_batch_if_terminal(
                            &batch_id,
                            &mut statuses,
                            &mut status_order,
                            &mut batch_digests,
                            &mut digest_watchers,
                            &mut digest_outcomes,
                            &mut pending_waiters,
                        );
                    }

                    acknowledgement.acknowledge();
                }
                Message::Report(Update::Tip(..)) => {}
            }
        }
        warn!("mempool actor stopped: all senders dropped");
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Actor, ActorReceiver, Config, DigestOutcome, IngestStatus, Mailbox, Message, PoolEntry,
        PoolLane, ProposedBatch, StoredBatchStatus, SubmissionLane, Tagged, TxStatus,
        batch_status_from_outcomes, can_admit_submission, executed, ingest_status_from_batch,
        keep_tagged, new_transactions, pop_lane_proposal, pop_proposal, resolve_proposed_batches,
        status_for_finalized_block, tagged_copies, total_bytes_for, tx_status_from_batch,
    };
    use crate::Candidate;
    use ahash::{AHashMap, AHashSet};
    use commonware_cryptography::{Signer, ed25519, sha256};
    use commonware_math::algebra::Random;
    use commonware_parallel::{Rayon, Sequential};
    use commonware_runtime::{Runner as _, Supervisor as _};
    use commonware_utils::{NZUsize, Participant};
    use constantinople_auth::{Tags, tag_bits};
    use constantinople_primitives::{
        Outcomes, PublicKeyCache, TRANSACTION_NAMESPACE, Transaction, TransactionPublicKey,
    };
    use core::num::NonZeroU64;
    use rand::{SeedableRng, rngs::StdRng};
    use std::{
        collections::VecDeque,
        sync::{Arc, OnceLock},
    };
    use tokio::sync::{mpsc, oneshot};

    #[test]
    #[should_panic(expected = "pool must leave capacity for background submissions")]
    fn background_requires_capacity_beyond_foreground_reserve() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let (mailbox, receiver) =
                Mailbox::<sha256::Digest, ed25519::PublicKey, sha256::Sha256>::channel(1);
            let config = Config {
                max_pool_bytes: 1_000,
                max_propose_bytes: 1_000,
                namespace: TRANSACTION_NAMESPACE,
                drop_grace_blocks: 2,
                strategy: Sequential,
                public_key_cache: PublicKeyCache::new(
                    context.child("public_key_cache"),
                    NZUsize!(16),
                ),
                admission: None,
            };

            let _actor = Actor::new(
                context,
                config,
                mailbox,
                receiver,
                Arc::new(OnceLock::new()),
            );
        });
    }

    #[test]
    fn terminal_batch_statuses_preserve_ingest_truth() {
        assert_eq!(
            ingest_status_from_batch::<sha256::Digest>(&StoredBatchStatus::Accepted),
            IngestStatus::Accepted,
        );
        assert_eq!(
            ingest_status_from_batch::<sha256::Digest>(&StoredBatchStatus::Finalized { height: 7 }),
            IngestStatus::Accepted,
        );
        assert_eq!(
            ingest_status_from_batch(&StoredBatchStatus::PartiallyFinalized {
                height: 7,
                included: vec![sha256::Digest::from([1; 32])],
                filtered: vec![sha256::Digest::from([2; 32])],
            }),
            IngestStatus::Dropped,
        );
        assert_eq!(
            ingest_status_from_batch::<sha256::Digest>(&StoredBatchStatus::Dropped),
            IngestStatus::Dropped,
        );
    }

    #[test]
    fn partial_finalization_reports_filtered_digests() {
        let mut rng = StdRng::from_seed([7; 32]);
        let first = sha256::Digest::random(&mut rng);
        let second = sha256::Digest::random(&mut rng);
        let third = sha256::Digest::random(&mut rng);
        let digests = vec![first, second, third];
        let finalized = [first, third].into_iter().collect::<AHashSet<_>>();

        let status = status_for_finalized_block(42, &digests, &finalized);

        assert_eq!(
            status,
            Some(TxStatus::PartiallyFinalized {
                height: 42,
                included: 2,
                filtered: 1,
            }),
        );
    }

    #[test]
    fn finalized_status_requires_full_inclusion() {
        let mut rng = StdRng::from_seed([9; 32]);
        let first = sha256::Digest::random(&mut rng);
        let second = sha256::Digest::random(&mut rng);
        let digests = vec![first, second];
        let finalized = [first, second].into_iter().collect::<AHashSet<_>>();

        let status = status_for_finalized_block(11, &digests, &finalized);

        assert_eq!(status, Some(TxStatus::Finalized { height: 11 }));
    }

    #[test]
    fn new_transactions_filters_duplicate_digests() {
        let signer = ed25519::PrivateKey::from_seed(1);
        let recipient = ed25519::PrivateKey::from_seed(2).public_key();
        let transaction = Transaction::new(
            TransactionPublicKey::ed25519(signer.public_key()),
            TransactionPublicKey::ed25519(recipient),
            NonZeroU64::new(1).expect("non-zero"),
            0,
        )
        .seal_and_sign(
            &signer,
            TRANSACTION_NAMESPACE,
            &mut sha256::Sha256::default(),
        );
        let duplicate = transaction.clone();
        let mut known: AHashSet<_> = AHashSet::new();

        let accepted = new_transactions(vec![transaction.into(), duplicate.into()], &mut known);

        assert_eq!(accepted.len(), 1);
        assert_eq!(known.len(), 1);
    }

    #[test]
    fn batch_status_waits_for_duplicate_digest_outcomes() {
        let mut rng = StdRng::from_seed([11; 32]);
        let first = sha256::Digest::random(&mut rng);
        let second = sha256::Digest::random(&mut rng);
        let digests = vec![first, second];
        let outcomes = [(first, DigestOutcome::Finalized { height: 7 })]
            .into_iter()
            .collect::<AHashMap<_, _>>();

        let status = batch_status_from_outcomes(&digests, &outcomes);

        assert_eq!(status, None);
    }

    #[test]
    fn batch_status_reports_partially_finalized_duplicate_batch() {
        let mut rng = StdRng::from_seed([13; 32]);
        let first = sha256::Digest::random(&mut rng);
        let second = sha256::Digest::random(&mut rng);
        let digests = vec![first, second];
        let outcomes = [
            (first, DigestOutcome::Finalized { height: 7 }),
            (second, DigestOutcome::Dropped),
        ]
        .into_iter()
        .collect::<AHashMap<_, _>>();

        let status = batch_status_from_outcomes(&digests, &outcomes);

        assert_eq!(
            status,
            Some(StoredBatchStatus::PartiallyFinalized {
                height: 7,
                included: vec![first],
                filtered: vec![second],
            }),
        );
    }

    /// A speculative reuse can split one selection across two finalized
    /// blocks: the filtered digest lands in the parent, the remainder in the
    /// next block this node proposes. Both must resolve as finalized.
    #[test]
    fn split_selection_finalizes_across_two_blocks() {
        let mut rng = StdRng::from_seed([17; 32]);
        let filtered = sha256::Digest::random(&mut rng);
        let reused = sha256::Digest::random(&mut rng);
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![filtered, reused],
        }]);
        let mut known: AHashSet<_> = [filtered, reused].into_iter().collect();
        let mut outcomes = AHashMap::new();
        let watchers = AHashMap::new();

        // The parent block (containing the filtered digest) finalizes first.
        let parent_body: AHashSet<_> = [filtered].into_iter().collect();
        resolve_proposed_batches(
            &mut proposed,
            &parent_body,
            &AHashSet::new(),
            2,
            10,
            &mut known,
            &mut outcomes,
            &watchers,
            |_| false,
        );
        assert_eq!(proposed.len(), 1, "remainder must stay outstanding");
        assert_eq!(proposed[0].digests, vec![reused]);
        assert_eq!(
            batch_status_from_outcomes(&[filtered, reused], &outcomes),
            None,
            "batch must not resolve until the remainder settles"
        );

        // The reuse block (containing the remainder) finalizes next.
        let reuse_body: AHashSet<_> = [reused].into_iter().collect();
        resolve_proposed_batches(
            &mut proposed,
            &reuse_body,
            &AHashSet::new(),
            3,
            10,
            &mut known,
            &mut outcomes,
            &watchers,
            |_| false,
        );
        assert!(proposed.is_empty());
        assert!(known.is_empty());
        assert_eq!(
            batch_status_from_outcomes(&[filtered, reused], &outcomes),
            Some(StoredBatchStatus::Finalized { height: 3 }),
            "both digests finalized, split across blocks"
        );
    }

    /// A remainder that never finalizes still ages out at the grace bound.
    #[test]
    fn split_selection_remainder_drops_after_grace() {
        let mut rng = StdRng::from_seed([19; 32]);
        let included = sha256::Digest::random(&mut rng);
        let dead = sha256::Digest::random(&mut rng);
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![included, dead],
        }]);
        let mut known: AHashSet<_> = [included, dead].into_iter().collect();
        let mut outcomes = AHashMap::new();
        let watchers = AHashMap::new();

        let first_body: AHashSet<_> = [included].into_iter().collect();
        resolve_proposed_batches(
            &mut proposed,
            &first_body,
            &AHashSet::new(),
            2,
            3,
            &mut known,
            &mut outcomes,
            &watchers,
            |_| false,
        );
        assert_eq!(proposed.len(), 1);

        // Nothing includes the remainder; grace (height 2 + 3) expires it.
        let empty_body = AHashSet::new();
        resolve_proposed_batches(
            &mut proposed,
            &empty_body,
            &AHashSet::new(),
            5,
            3,
            &mut known,
            &mut outcomes,
            &watchers,
            |_| false,
        );
        assert!(proposed.is_empty());
        assert_eq!(
            batch_status_from_outcomes(&[included, dead], &outcomes),
            Some(StoredBatchStatus::PartiallyFinalized {
                height: 2,
                included: vec![included],
                filtered: vec![dead],
            }),
        );
    }

    /// A whole selection that lands entirely in one block resolves
    /// immediately; one that is never included drops once the grace window
    /// expires.
    #[test]
    fn whole_selection_finalizes_in_one_block_or_drops_after_grace() {
        let mut rng = StdRng::from_seed([23; 32]);
        let a = sha256::Digest::random(&mut rng);
        let b = sha256::Digest::random(&mut rng);

        // Full inclusion resolves immediately.
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![a, b],
        }]);
        let mut known: AHashSet<_> = [a, b].into_iter().collect();
        let mut outcomes = AHashMap::new();
        let body: AHashSet<_> = [a, b].into_iter().collect();
        resolve_proposed_batches(
            &mut proposed,
            &body,
            &AHashSet::new(),
            2,
            10,
            &mut known,
            &mut outcomes,
            &AHashMap::new(),
            |_| false,
        );
        assert!(proposed.is_empty());
        assert_eq!(
            batch_status_from_outcomes(&[a, b], &outcomes),
            Some(StoredBatchStatus::Finalized { height: 2 }),
        );

        // No inclusion within grace keeps the batch pending, then drops it.
        let c = sha256::Digest::random(&mut rng);
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![c],
        }]);
        let mut known: AHashSet<_> = [c].into_iter().collect();
        let mut outcomes = AHashMap::new();
        resolve_proposed_batches(
            &mut proposed,
            &AHashSet::new(),
            &AHashSet::new(),
            3,
            3,
            &mut known,
            &mut outcomes,
            &AHashMap::new(),
            |_| false,
        );
        assert_eq!(proposed.len(), 1, "still within grace");
        resolve_proposed_batches(
            &mut proposed,
            &AHashSet::new(),
            &AHashSet::new(),
            5,
            3,
            &mut known,
            &mut outcomes,
            &AHashMap::new(),
            |_| false,
        );
        assert!(proposed.is_empty());
        assert_eq!(
            batch_status_from_outcomes(&[c], &outcomes),
            Some(StoredBatchStatus::Dropped),
        );
    }

    #[test]
    fn outcome_bits_split_the_last_block_into_applied_and_rejected() {
        let mut rng = StdRng::from_seed([29; 32]);
        let digests: Vec<_> = (0..3).map(|_| sha256::Digest::random(&mut rng)).collect();
        let mut outcomes = Outcomes::zeroes(3);
        outcomes.set(0, true);
        outcomes.set(2, true);

        let (applied, rejected) = executed(Some((4, digests.clone())), 5, &outcomes);
        assert_eq!(applied, [digests[0], digests[2]].into_iter().collect());
        assert_eq!(rejected, [digests[1]].into_iter().collect());

        // Outcome bits say nothing about a block that is not the parent, or
        // that this node did not see.
        for included in [
            None,
            Some((3, digests.clone())),
            Some((4, digests[..2].to_vec())),
        ] {
            let (applied, rejected) = executed(included, 5, &outcomes);
            assert!(applied.is_empty() && rejected.is_empty());
        }
    }

    /// A transaction that a finalized block lists gets its outcome with the
    /// next block, without waiting for the grace window.
    #[test]
    fn a_listed_transaction_resolves_as_applied_or_rejected() {
        let mut rng = StdRng::from_seed([31; 32]);
        let applied = sha256::Digest::random(&mut rng);
        let rejected = sha256::Digest::random(&mut rng);
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![applied, rejected],
        }]);
        let mut known: AHashSet<_> = [applied, rejected].into_iter().collect();
        let mut outcomes = AHashMap::new();

        let (_, returned) = resolve_proposed_batches(
            &mut proposed,
            &[applied].into_iter().collect(),
            &[rejected].into_iter().collect(),
            2,
            10,
            &mut known,
            &mut outcomes,
            &AHashMap::new(),
            |_| true,
        );
        assert!(returned.is_empty());
        assert!(proposed.is_empty());
        assert!(known.is_empty());
        assert_eq!(
            batch_status_from_outcomes(&[applied, rejected], &outcomes),
            Some(StoredBatchStatus::PartiallyFinalized {
                height: 2,
                included: vec![applied],
                filtered: vec![rejected],
            }),
        );
        assert_eq!(
            batch_status_from_outcomes(&[rejected], &outcomes),
            Some(StoredBatchStatus::Rejected { height: 2 }),
        );
        assert_eq!(
            tx_status_from_batch(&StoredBatchStatus::<sha256::Digest>::Rejected { height: 2 }),
            Some(TxStatus::Rejected { height: 2 }),
        );
    }

    /// A proposed transaction that reached no finalized block goes back to
    /// the pool if the caller says so, and is dropped otherwise.
    #[test]
    fn an_unlisted_transaction_returns_or_drops_after_grace() {
        let mut rng = StdRng::from_seed([37; 32]);
        let returning = sha256::Digest::random(&mut rng);
        let dropping = sha256::Digest::random(&mut rng);
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![returning, dropping],
        }]);
        let mut known: AHashSet<_> = [returning, dropping].into_iter().collect();
        let mut outcomes = AHashMap::new();

        for (height, expired) in [(4, false), (5, true)] {
            let (_, returned) = resolve_proposed_batches(
                &mut proposed,
                &AHashSet::new(),
                &AHashSet::new(),
                height,
                3,
                &mut known,
                &mut outcomes,
                &AHashMap::new(),
                |digest| *digest == returning,
            );
            if !expired {
                assert!(returned.is_empty());
                assert_eq!(proposed.len(), 1, "still within grace");
                continue;
            }
            assert_eq!(returned, vec![returning]);
            assert!(proposed.is_empty());
        }

        // The returned transaction is still pending and still known, so a
        // second submission of it is a duplicate.
        assert!(known.contains(&returning));
        assert!(!known.contains(&dropping));
        assert_eq!(batch_status_from_outcomes(&[returning], &outcomes), None);
        assert_eq!(
            batch_status_from_outcomes(&[dropping], &outcomes),
            Some(StoredBatchStatus::Dropped),
        );
    }

    /// A transfer by the X25519 account with secret `seed`, with the tags its
    /// sender would submit to a committee of `validators`.
    fn tagged_candidate(seed: u64, validators: u32) -> Candidate<sha256::Sha256> {
        let mut secret = [0u8; 32];
        secret[..8].copy_from_slice(&seed.to_be_bytes());
        secret[31] = 1;
        let sender = constantinople_auth::PrivateKey::from(secret);
        let transaction = Transaction::new(
            TransactionPublicKey::x25519(sender.public_key()),
            TransactionPublicKey::ed25519(ed25519::PrivateKey::from_seed(2).public_key()),
            NonZeroU64::new(1).expect("non-zero"),
            0,
        )
        .seal_for_mac(&mut sha256::Sha256::default());
        let bits = tag_bits(validators);
        let validator = constantinople_auth::PrivateKey::from([9; 32]).public_key();
        let key = sender
            .with_validator(TRANSACTION_NAMESPACE, &validator)
            .expect("validator key is not low order");
        let mut authenticator = Tags::with_capacity(bits, validators as usize);
        for index in 0..validators {
            authenticator.push(&key.tag.tag(
                Participant::new(index),
                transaction.message_digest().as_ref(),
                bits,
            ));
        }
        Candidate {
            transaction,
            authenticator: Some(authenticator),
        }
    }

    /// The pool keeps a copy of exactly the proposed transactions that are
    /// authenticated by tags, in the order proposed, whether the copies are
    /// made on one thread or on a pool.
    #[test]
    fn tagged_copies_are_the_tagged_transactions_in_order() {
        let mut proposal: Vec<Candidate<sha256::Sha256>> = Vec::new();
        for seed in 0..40u64 {
            proposal.push(tagged_candidate(seed, 6));
            if seed % 3 == 0 {
                proposal.extend(pool_entry(100 + seed, 2, 0).transactions);
            }
        }
        let expected: Vec<_> = proposal
            .iter()
            .filter(|candidate| candidate.authenticator.is_some())
            .collect();
        assert_eq!(expected.len(), 40);

        let pool = Rayon::new(NZUsize!(4)).expect("pool starts");
        for copies in [
            tagged_copies(&Sequential, &proposal),
            tagged_copies(&pool, &proposal),
        ] {
            assert_eq!(copies.len(), expected.len());
            for (copy, original) in copies.iter().zip(&expected) {
                assert_eq!(copy.transaction, original.transaction);
                assert_eq!(copy.authenticator, original.authenticator);
            }
        }

        // A proposal of signed transactions keeps nothing.
        let signed = pool_entry(7, 3, 0).transactions;
        assert!(tagged_copies(&Sequential, &signed).is_empty());
    }

    /// A transaction that is proposed again after it returned to the pool
    /// keeps the number of times it returned.
    #[test]
    fn a_transaction_proposed_again_keeps_its_returns() {
        let first = tagged_candidate(1, 6);
        let second = tagged_candidate(2, 6);
        let first_digest = *first.transaction.message_digest();
        let second_digest = *second.transaction.message_digest();
        let mut tagged: AHashMap<sha256::Digest, Tagged<sha256::Sha256>> = AHashMap::new();

        keep_tagged(&mut tagged, vec![first.clone()]);
        assert_eq!(tagged[&first_digest].returns, 0);
        tagged.get_mut(&first_digest).expect("kept").returns = 2;

        keep_tagged(&mut tagged, vec![first, second.clone()]);
        assert_eq!(tagged.len(), 2);
        assert_eq!(tagged[&first_digest].returns, 2);
        assert_eq!(tagged[&second_digest].returns, 0);
        assert_eq!(
            tagged[&second_digest].candidate.authenticator,
            second.authenticator
        );
    }

    /// A proposal hands over every transaction of the pool, tagged or signed,
    /// each with what its sender submitted.
    #[test]
    fn actor_proposes_tagged_and_signed_transactions_together() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let mut transactions = vec![tagged_candidate(1, 6), tagged_candidate(2, 6)];
            transactions.extend(pool_entry(3, 1, 0).transactions);
            let digests: Vec<_> = transactions
                .iter()
                .map(|candidate| *candidate.transaction.message_digest())
                .collect();
            let (sender, rx) = mpsc::channel(8);
            let mailbox = Mailbox::new(sender.clone());
            let public_key_cache = PublicKeyCache::new(context.child("cache"), NZUsize!(16));
            let actor = Actor::<_, sha256::Digest, ed25519::PublicKey, sha256::Sha256, _>::new(
                context,
                Config {
                    max_pool_bytes: 4 * total_bytes_for(&transactions),
                    max_propose_bytes: total_bytes_for(&transactions),
                    namespace: TRANSACTION_NAMESPACE,
                    drop_grace_blocks: 3,
                    strategy: Sequential,
                    public_key_cache,
                    admission: None,
                },
                mailbox.clone(),
                ActorReceiver { rx },
                Arc::new(OnceLock::new()),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let _handle = actor.start(listener);

            let result = mailbox
                .try_ingest("mixed".into(), digests.clone(), transactions.clone())
                .unwrap();
            assert!(matches!(result.await.unwrap(), IngestStatus::Accepted));

            let (response, result) = oneshot::channel();
            sender
                .send(Message::Propose {
                    height: 1,
                    filled: 0,
                    response,
                })
                .await
                .unwrap();
            let proposal = result.await.unwrap();
            assert_eq!(proposal.len(), transactions.len());
            for (proposed, submitted) in proposal.iter().zip(&transactions) {
                assert_eq!(proposed.transaction, submitted.transaction);
                assert_eq!(proposed.authenticator, submitted.authenticator);
            }

            // The pool is empty now: nothing is proposed twice.
            let (response, result) = oneshot::channel();
            sender
                .send(Message::Propose {
                    height: 2,
                    filled: 0,
                    response,
                })
                .await
                .unwrap();
            assert!(result.await.unwrap().is_empty());
        });
    }

    fn pool_entry(seed: u64, txs: usize, total_bytes: usize) -> PoolEntry<sha256::Sha256> {
        let signer = ed25519::PrivateKey::from_seed(seed);
        let recipient = ed25519::PrivateKey::from_seed(seed + 100).public_key();
        let transactions = (0..txs as u64)
            .map(|nonce| {
                Transaction::new(
                    TransactionPublicKey::ed25519(signer.public_key()),
                    TransactionPublicKey::ed25519(recipient.clone()),
                    NonZeroU64::new(1).expect("non-zero"),
                    nonce,
                )
                .seal_and_sign(
                    &signer,
                    TRANSACTION_NAMESPACE,
                    &mut sha256::Sha256::default(),
                )
                .into()
            })
            .collect();
        PoolEntry {
            transactions,
            total_bytes,
        }
    }

    #[test]
    fn pop_proposal_respects_remaining_headroom() {
        let mut pool = PoolLane {
            entries: VecDeque::from([pool_entry(1, 2, 600), pool_entry(2, 1, 300)]),
            bytes: 900,
        };
        let mut proposed = VecDeque::new();

        // Insufficient headroom preserves the FIFO entry for a later proposal.
        let (txs, selected_bytes) = pop_lane_proposal(&mut pool, &mut proposed, 5, 500, 1_000);
        assert!(txs.is_empty());
        assert_eq!(selected_bytes, 0);
        assert_eq!(pool.entries.len(), 2);
        assert_eq!(pool.bytes, 900);
        assert!(proposed.is_empty());

        // Headroom covering only the head entry stops before the next.
        let (txs, selected_bytes) = pop_lane_proposal(&mut pool, &mut proposed, 5, 400, 1_000);
        assert_eq!(txs.len(), 2);
        assert_eq!(selected_bytes, 600);
        assert_eq!(pool.entries.len(), 1);
        assert_eq!(pool.bytes, 300);
        assert_eq!(proposed.len(), 1);

        // A full block has no headroom and nothing is served.
        let mut pool = PoolLane {
            entries: VecDeque::from([pool_entry(3, 1, 400)]),
            bytes: 400,
        };
        for filled in [300, 301, usize::MAX] {
            let (txs, selected_bytes) = pop_lane_proposal(&mut pool, &mut proposed, 5, filled, 300);
            assert!(txs.is_empty(), "no headroom left");
            assert_eq!(selected_bytes, 0);
        }

        // An empty proposal obeys the same strict budget.
        let (txs, selected_bytes) = pop_lane_proposal(&mut pool, &mut proposed, 5, 0, 300);
        assert!(txs.is_empty());
        assert_eq!(selected_bytes, 0);
        assert_eq!(pool.entries.len(), 1);
        assert_eq!(pool.bytes, 400);
    }

    #[test]
    fn pop_proposal_accepts_exact_transaction_budget() {
        for filled in [0, 100] {
            let mut pool = PoolLane {
                entries: VecDeque::from([pool_entry(1, 2, 600), pool_entry(2, 1, 300)]),
                bytes: 900,
            };
            let mut proposed = VecDeque::new();

            let (txs, selected_bytes) =
                pop_lane_proposal(&mut pool, &mut proposed, 5, filled, filled + 599);
            assert!(txs.is_empty());
            assert_eq!(selected_bytes, 0);
            assert_eq!(pool.bytes, 900);
            assert!(proposed.is_empty());

            let (txs, selected_bytes) =
                pop_lane_proposal(&mut pool, &mut proposed, 5, filled, filled + 900);
            assert_eq!(txs.len(), 3);
            assert_eq!(selected_bytes, 900);
            assert!(pool.entries.is_empty());
            assert_eq!(pool.bytes, 0);
            assert_eq!(proposed.len(), 2);
        }
    }

    #[test]
    fn actor_drops_oversized_batches_without_retaining_digests() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let transactions = pool_entry(1, 2, 0).transactions;
            let digests: Vec<_> = transactions
                .iter()
                .map(|tx| *tx.transaction.message_digest())
                .collect();
            let max_propose_bytes = total_bytes_for(&transactions[..1]);
            let (sender, rx) = mpsc::channel(8);
            let mailbox = Mailbox::new(sender.clone());
            let public_key_cache = PublicKeyCache::new(context.child("cache"), NZUsize!(16));
            let actor = Actor::<_, sha256::Digest, ed25519::PublicKey, sha256::Sha256, _>::new(
                context,
                Config {
                    max_pool_bytes: total_bytes_for(&transactions),
                    max_propose_bytes,
                    namespace: TRANSACTION_NAMESPACE,
                    drop_grace_blocks: 3,
                    strategy: Sequential,
                    public_key_cache,
                    admission: None,
                },
                mailbox.clone(),
                ActorReceiver { rx },
                Arc::new(OnceLock::new()),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let _handle = actor.start(listener);

            let result = mailbox
                .try_submit(
                    "oversized-submit".into(),
                    digests.clone(),
                    transactions
                        .iter()
                        .map(|candidate| candidate.transaction.clone())
                        .collect(),
                )
                .unwrap();
            assert_eq!(result.await.unwrap(), TxStatus::Dropped);

            let result = mailbox
                .try_ingest(
                    "oversized-ingest".into(),
                    digests.clone(),
                    transactions.clone(),
                )
                .unwrap();
            assert!(matches!(result.await.unwrap(), IngestStatus::Dropped));

            // A rejected batch must leave its transactions eligible for admission.
            let result = mailbox
                .try_ingest(
                    "fits".into(),
                    vec![digests[0]],
                    vec![transactions[0].clone()],
                )
                .unwrap();
            assert!(matches!(result.await.unwrap(), IngestStatus::Accepted));

            let (response, result) = oneshot::channel();
            sender
                .send(Message::Propose {
                    height: 1,
                    filled: 0,
                    response,
                })
                .await
                .unwrap();
            let proposal = result.await.unwrap();
            assert_eq!(proposal.len(), 1);
            assert_eq!(*proposal[0].transaction.message_digest(), digests[0]);
            assert_eq!(total_bytes_for(&proposal), max_propose_bytes);
        });
    }

    #[test]
    fn foreground_consumes_proposal_before_background() {
        let foreground_entry = pool_entry(4, 1, 1_000);
        let foreground_digest = *foreground_entry.transactions[0]
            .transaction
            .message_digest();
        let mut foreground_pool = PoolLane {
            entries: VecDeque::from([foreground_entry]),
            bytes: 1_000,
        };
        let mut background_pool = PoolLane {
            entries: VecDeque::from([pool_entry(5, 1, 400)]),
            bytes: 400,
        };
        let mut proposed = VecDeque::new();

        let transactions = pop_proposal(
            &mut foreground_pool,
            &mut background_pool,
            &mut proposed,
            5,
            0,
            1_000,
        );

        assert_eq!(transactions.len(), 1);
        assert_eq!(
            *transactions[0].transaction.message_digest(),
            foreground_digest
        );
        assert!(foreground_pool.entries.is_empty());
        assert_eq!(foreground_pool.bytes, 0);
        assert_eq!(background_pool.entries.len(), 1);
        assert_eq!(background_pool.bytes, 400);
    }

    #[test]
    fn background_borrows_full_proposal_when_foreground_is_empty() {
        let mut foreground_pool = PoolLane::new();
        let mut background_pool = PoolLane {
            entries: VecDeque::from([pool_entry(6, 1, 600), pool_entry(7, 1, 400)]),
            bytes: 1_000,
        };
        let mut proposed = VecDeque::new();

        let transactions = pop_proposal(
            &mut foreground_pool,
            &mut background_pool,
            &mut proposed,
            5,
            0,
            1_000,
        );

        assert_eq!(transactions.len(), 2);
        assert!(background_pool.entries.is_empty());
        assert_eq!(background_pool.bytes, 0);
        assert_eq!(proposed.len(), 2);
    }

    #[test]
    fn proposal_lanes_share_remaining_headroom() {
        for filled in [0, 100] {
            let mut foreground_pool = PoolLane {
                entries: VecDeque::from([pool_entry(8, 1, 600)]),
                bytes: 600,
            };
            let mut background_pool = PoolLane {
                entries: VecDeque::from([pool_entry(9, 1, 400)]),
                bytes: 400,
            };
            let mut proposed = VecDeque::new();

            let transactions = pop_proposal(
                &mut foreground_pool,
                &mut background_pool,
                &mut proposed,
                5,
                filled,
                filled + 999,
            );
            assert_eq!(transactions.len(), 1);
            assert_eq!(foreground_pool.bytes, 0);
            assert_eq!(background_pool.bytes, 400);
            assert_eq!(background_pool.entries.len(), 1);
            assert_eq!(proposed.len(), 1);

            let transactions = pop_proposal(
                &mut foreground_pool,
                &mut background_pool,
                &mut proposed,
                5,
                filled + 600,
                filled + 1_000,
            );
            assert_eq!(transactions.len(), 1);
            assert_eq!(background_pool.bytes, 0);
            assert!(background_pool.entries.is_empty());
            assert_eq!(proposed.len(), 2);
        }
    }

    #[test]
    fn both_lanes_reject_batches_above_proposal_budget() {
        for lane in [SubmissionLane::Foreground, SubmissionLane::Background] {
            assert!(can_admit_submission(lane, 0, 0, 300, 1_000, 300));
            assert!(!can_admit_submission(lane, 0, 0, 301, 1_000, 300));
        }
    }

    #[test]
    fn saturated_background_preserves_foreground_admission() {
        assert!(can_admit_submission(
            SubmissionLane::Foreground,
            0,
            700,
            300,
            1_000,
            300,
        ));
        assert!(!can_admit_submission(
            SubmissionLane::Background,
            0,
            700,
            1,
            1_000,
            300,
        ));
        assert!(!can_admit_submission(
            SubmissionLane::Foreground,
            0,
            700,
            301,
            1_000,
            300,
        ));
    }
}
