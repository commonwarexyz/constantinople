//! Mempool webserver actor.
//!
//! Owns byte-bounded foreground and background FIFO pools. Receives
//! batch submissions from HTTP handlers and serves proposals to the
//! consensus layer via the [`Mailbox`].

use super::{
    AccountReader, ActorReceiver, Mailbox, http,
    mailbox::{Message, SubmissionLane},
};
use ahash::{AHashMap, AHashSet};
use commonware_codec::EncodeSize;
use commonware_consensus::simplex::marshal::Update;
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_parallel::Strategy;
use commonware_runtime::{ContextCell, Handle, Metrics, Spawner, spawn_cell};
use commonware_utils::{Acknowledgement, channel::fallible::OneshotExt};
use constantinople_primitives::{LazySignedTransaction, VerifiedTransaction};
use futures::future::{Either, select};
use serde::{Deserialize, Serialize};
use std::{
    collections::{VecDeque, hash_map::Entry},
    fmt::Display,
    hash::Hash,
    pin::pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tracing::warn;

const MAX_STATUS_ENTRIES: usize = 1_000_000;

/// Most messages pulled from the mailbox ahead of the one being served when proposal priority
/// is on.
const MAX_BACKLOG: usize = 4096;

/// Digests of block-report bookkeeping between chances to serve a queued proposal request when
/// proposal priority is on. A few thousand digests take on the order of a millisecond.
const REPORT_SLICE_DIGESTS: usize = 4096;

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
    /// Every payment finalized. The height is the last one that included a payment.
    Finalized { height: u64 },
    /// Some payments finalized. The height is the last one that included a payment.
    PartiallyFinalized {
        height: u64,
        included: u64,
        filtered: u64,
    },
    /// No payment in the batch was recorded as finalized.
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
    /// Every payment finalized. The height is the last one that included a payment.
    Finalized { height: u64 },
    /// Some payments finalized. The height is the last one that included a payment.
    PartiallyFinalized {
        height: u64,
        included: Vec<String>,
        filtered: Vec<String>,
    },
    /// No payment in the batch was recorded as finalized.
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
    /// Maximum packed bytes per proposal and standalone bytes per admitted batch.
    /// Callers must reserve block framing from their encoded-block budget
    /// before setting this limit.
    pub max_propose_bytes: usize,
    /// Transaction signing namespace used for signature verification.
    pub namespace: &'static [u8],
    /// Number of finalized blocks to wait before dropping an outstanding payment,
    /// counted from the height where it was proposed.
    pub drop_grace_blocks: u64,
    /// Parallel execution strategy for ingress batch verification (decoding,
    /// seal hashing, batch signature verification), finalized-block digest
    /// extraction and block release in the actor, and hex-encoding digest
    /// lists for status responses.
    pub strategy: St,
}

/// The actor owns digest reservations. Verification workers can prepare the bytes independently.
pub(super) enum Submitted<H: Hasher> {
    Direct(Vec<VerifiedTransaction<H>>),
    Prepared(PoolEntry<H>),
}

impl<H: Hasher> From<Vec<VerifiedTransaction<H>>> for Submitted<H> {
    fn from(txs: Vec<VerifiedTransaction<H>>) -> Self {
        Self::Direct(txs)
    }
}

impl<H: Hasher> Submitted<H> {
    pub(super) fn verified(txs: Vec<VerifiedTransaction<H>>) -> (Self, Vec<H::Digest>) {
        // Every submitted position gets a result, even when the pool has seen the digest.
        let digests: Vec<_> = txs.iter().map(|tx| *tx.message_digest()).collect();

        // Admission charges the entire independently encoded payment.
        let transactions: Vec<_> = txs.into_iter().map(LazySignedTransaction::new).collect();
        let total_bytes = transactions.iter().map(EncodeSize::encode_size).sum();
        let mut entry = PoolEntry {
            transactions,
            digests: digests.clone(),
            total_bytes,
            block_bytes: 0,
        };
        entry.pack();
        (Self::Prepared(entry), digests)
    }

    /// Returns the accepted payments and whether their encoding still needs packing.
    fn reserve(self, payments: &mut Payments<H::Digest>) -> (PoolEntry<H>, bool) {
        let mut entry = match self {
            Self::Direct(raw) => return (new_entry(raw, payments), true),
            Self::Prepared(entry) => entry,
        };

        // Keep the first in-flight copy in FIFO order.
        let original = entry.digests.len();
        let mut kept = 0;
        let mut scanned = 0;
        entry.transactions.retain(|_| {
            let digest = entry.digests[scanned];
            scanned += 1;
            let payment = payments.entry(digest).or_default();
            if payment.in_flight {
                return false;
            }
            payment.in_flight = true;
            if kept != scanned - 1 {
                entry.digests[kept] = digest;
            }
            kept += 1;
            true
        });

        // Filtering changes both the charge and the adjacency of the surviving payments.
        if kept != original {
            entry.digests.truncate(kept);
            entry.total_bytes = entry.transactions.iter().map(EncodeSize::encode_size).sum();
        }
        (entry, kept != original)
    }

    #[cfg(test)]
    pub(super) fn into_values(self) -> Vec<VerifiedTransaction<H>> {
        match self {
            Self::Direct(raw) => raw,
            Self::Prepared(entry) => entry
                .transactions
                .into_iter()
                .map(|tx| tx.into_value().expect("verified payment"))
                .collect(),
        }
    }
}

/// A batch of transactions waiting in the pool.
///
/// Each handle can move directly into a block body. The handles in this entry
/// share a buffer holding exactly their encoded payments.
pub(super) struct PoolEntry<H: Hasher> {
    transactions: Vec<LazySignedTransaction<H>>,
    /// The message digest of each transaction, in order.
    digests: Vec<H::Digest>,
    total_bytes: usize,
    /// Encoded cost when this entry starts at a block boundary.
    block_bytes: usize,
}

impl<H: Hasher> PoolEntry<H> {
    fn pack(&mut self) {
        LazySignedTransaction::pack(&mut self.transactions);
        self.block_bytes = LazySignedTransaction::block_bytes(&self.transactions);
    }

    /// Take the longest prefix that fits when the whole entry exceeds the budget.
    fn take_prefix(&mut self, budget: usize) -> Option<Self> {
        // Stop at the first payment that would break FIFO order if skipped.
        let (count, block_bytes) = LazySignedTransaction::block_prefix(&self.transactions, budget);
        let total_bytes = self.transactions[..count]
            .iter()
            .map(EncodeSize::encode_size)
            .sum::<usize>();
        if count == 0 {
            return None;
        }

        // Each side can outlive the other. Give each its own encoding buffer.
        let mut transactions: Vec<_> = self.transactions.drain(..count).collect();
        LazySignedTransaction::pack(&mut transactions);
        self.total_bytes -= total_bytes;

        // The tail must stand alone when it leads the next proposal.
        self.pack();
        Some(Self {
            block_bytes,
            transactions,
            digests: self.digests.drain(..count).collect(),
            total_bytes,
        })
    }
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

/// Payments selected together at one proposal height.
struct ProposedBatch<D> {
    height: u64,
    digests: Vec<D>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DigestOutcome {
    Finalized { height: u64 },
    Dropped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IngestStatus {
    Accepted,
    Dropped,
}

const fn ingest_status_from_batch<D>(status: &StoredBatchStatus<D>) -> IngestStatus {
    match status {
        StoredBatchStatus::Accepted | StoredBatchStatus::Finalized { .. } => IngestStatus::Accepted,
        StoredBatchStatus::PartiallyFinalized { .. } | StoredBatchStatus::Dropped => {
            IngestStatus::Dropped
        }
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
    payments: &Payments<D>,
) -> Option<StoredBatchStatus<D>>
where
    D: Copy + Eq + Hash,
{
    let mut included = Vec::new();
    let mut filtered = Vec::new();
    let mut finalized_height = 0;

    for digest in digests {
        match payments.get(digest)?.outcome {
            Some(DigestOutcome::Finalized { height }) => {
                finalized_height = finalized_height.max(height);
                included.push(*digest);
            }
            Some(DigestOutcome::Dropped) => filtered.push(*digest),
            None => return None,
        }
    }

    if included.is_empty() {
        return Some(StoredBatchStatus::Dropped);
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

/// A retry can be in flight while an earlier outcome still belongs to a split batch.
#[derive(Default)]
struct Payment {
    in_flight: bool,
    outcome: Option<DigestOutcome>,
    batches: smallvec::SmallVec<[Arc<str>; 1]>,
}

type Payments<D> = AHashMap<D, Payment>;

fn watch_batch<D>(batch_id: &Arc<str>, digests: &[D], payments: &mut Payments<D>)
where
    D: Copy + Eq + Hash,
{
    for digest in digests {
        // One submission registers all its positions before another can append.
        let payment = payments.entry(*digest).or_default();
        if payment.batches.last() != Some(batch_id) {
            payment.batches.push(Arc::clone(batch_id));
        }
    }
}

fn forget_batch<D>(
    batch_id: &str,
    batch_digests: &mut AHashMap<Arc<str>, Vec<D>>,
    payments: &mut Payments<D>,
    pending_waiters: &mut AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>>,
) where
    D: Copy + Eq + Hash,
{
    pending_waiters.remove(batch_id);
    let Some(digests) = batch_digests.remove(batch_id) else {
        return;
    };

    // Bound the cost of repeated positions in a batch shared with other submitters.
    let mut shared = AHashSet::new();
    for digest in digests {
        if let Entry::Occupied(mut slot) = payments.entry(digest) {
            let payment = slot.get_mut();
            if payment.batches.len() > 1 && !shared.insert(digest) {
                continue;
            }
            payment.batches.retain(|id| id.as_ref() != batch_id);
            if payment.batches.is_empty() {
                // Eviction of the last receipt does not cancel the queued payment.
                if payment.in_flight {
                    payment.outcome = None;
                } else {
                    slot.remove();
                }
            }
        }
    }
}

/// Pops pool entries for a proposal at `height`, recording each served batch.
///
/// `filled` counts the standalone bytes of payments already selected.
/// Initial selections and refills both stay within the remaining budget.
fn pop_lane_proposal<H>(
    pool: &mut PoolLane<H>,
    proposed: &mut VecDeque<ProposedBatch<H::Digest>>,
    height: u64,
    filled: usize,
    max_propose_bytes: usize,
) -> (Vec<LazySignedTransaction<H>>, usize)
where
    H: Hasher,
{
    let budget = max_propose_bytes.saturating_sub(filled);
    let mut batch_txs = Vec::new();
    let mut batch_bytes = 0;

    while let Some(front) = pool.entries.front_mut() {
        let remaining = budget - batch_bytes;
        let entry = if front.block_bytes <= remaining {
            pool.entries.pop_front().expect("front was Some")
        } else if let Some(prefix) = front.take_prefix(remaining) {
            prefix
        } else {
            break;
        };
        pool.bytes -= entry.total_bytes;
        batch_bytes += entry.block_bytes;
        proposed.push_back(ProposedBatch {
            height,
            digests: entry.digests,
        });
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
) -> Vec<LazySignedTransaction<H>>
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

/// Applies one finalized block's digest set to the outstanding proposed
/// batches, recording the outcome of each payment.
///
/// Returns the batch ids whose digests gained outcomes, for terminal-status
/// resolution by the caller.
#[cfg(test)]
fn resolve_proposed_batches<D>(
    proposed: &mut VecDeque<ProposedBatch<D>>,
    finalized: &AHashSet<D>,
    height: u64,
    drop_grace_blocks: u64,
    payments: &mut Payments<D>,
) -> Vec<Arc<str>>
where
    D: Copy + Eq + Hash,
{
    let mut resolution = ReportResolution::new(height, drop_grace_blocks, proposed.len());
    resolution.examine(proposed, finalized, usize::MAX, payments);
    resolution.unsettled
}

/// One finalized block's effect on this node's proposed batches, applied in
/// bounded slices.
///
/// The block resolves exactly the batches proposed before it was reported.
/// They are the first `unexamined` entries of `proposed`.
///
/// Between slices the actor may serve proposal requests and nothing else.
/// Serving a request only pops pool entries and appends to `proposed` behind
/// the batches this block resolves. Resolution never touches the pools and
/// never examines those appended batches, so every result matches serving the
/// requests after the whole report.
///
/// A partial match does not prove the unmatched digests are dead. A
/// speculative reuse can split one selection across two finalized blocks,
/// with the filtered digests in the parent and the remainder in the next
/// block this node proposes. Matched digests finalize immediately. The
/// remainder stays outstanding until its own block is reported or the grace
/// window expires.
struct ReportResolution<D> {
    height: u64,
    drop_grace_blocks: u64,
    /// Batches at the front of `proposed` this block has yet to examine.
    unexamined: usize,
    /// Outstanding proposals have disjoint payments. After the last
    /// match, the remaining batches only need an expiration check.
    matched: usize,
    /// Examined batches still outstanding, in proposal order.
    retained: VecDeque<ProposedBatch<D>>,
    /// Submitted batches whose digests gained outcomes.
    affected: AHashSet<Arc<str>>,
    /// Batches still to check once every proposed batch has been examined.
    unsettled: Vec<Arc<str>>,
}

impl<D> ReportResolution<D>
where
    D: Copy + Eq + Hash,
{
    /// Starts resolving a block at `height` against the first `unexamined`
    /// proposed batches.
    fn new(height: u64, drop_grace_blocks: u64, unexamined: usize) -> Self {
        Self {
            height,
            drop_grace_blocks,
            unexamined,
            matched: 0,
            retained: VecDeque::new(),
            affected: AHashSet::new(),
            unsettled: Vec::new(),
        }
    }

    /// Records outcomes for whole batches from the front of `proposed` until
    /// `budget` digests are spent, returning whether every batch is examined.
    fn examine(
        &mut self,
        proposed: &mut VecDeque<ProposedBatch<D>>,
        finalized: &AHashSet<D>,
        budget: usize,
        payments: &mut Payments<D>,
    ) -> bool {
        let mut spent = 0usize;
        while self.unexamined > 0 && spent < budget {
            let batch = proposed
                .pop_front()
                .expect("unexamined batches must stay at the front");
            self.unexamined -= 1;
            spent = spent.saturating_add(batch.digests.len().max(1));

            let expired = self.height >= batch.height + self.drop_grace_blocks;
            let any_finalized = self.matched < finalized.len()
                && batch
                    .digests
                    .iter()
                    .any(|digest| finalized.contains(digest));
            if !any_finalized && !expired {
                self.retained.push_back(batch);
                continue;
            }

            let mut outstanding = Vec::new();
            for digest in &batch.digests {
                let payment = payments
                    .get_mut(digest)
                    .expect("proposed payment is tracked");
                for id in &payment.batches {
                    if !self.affected.contains(id) {
                        self.affected.insert(id.clone());
                    }
                }
                if finalized.contains(digest) {
                    self.matched += 1;
                    payment.outcome = Some(DigestOutcome::Finalized {
                        height: self.height,
                    });
                } else if expired {
                    // Expiring a retry cannot undo an earlier finalization.
                    payment.outcome.get_or_insert(DigestOutcome::Dropped);
                } else {
                    outstanding.push(*digest);
                    continue;
                }
                payment.in_flight = false;
                if payment.batches.is_empty() {
                    payments.remove(digest);
                }
            }
            if !outstanding.is_empty() {
                self.retained.push_back(ProposedBatch {
                    height: batch.height,
                    digests: outstanding,
                });
            }
        }
        if self.unexamined > 0 {
            return false;
        }

        // Batches proposed during the report follow the retained ones, as
        // they would had they been proposed after it.
        self.retained.append(proposed);
        std::mem::swap(proposed, &mut self.retained);
        self.unsettled.extend(self.affected.drain());
        true
    }

    /// Resolves terminal statuses for affected batches until `budget` digests
    /// are spent, returning whether every affected batch is checked. Call
    /// only after [`Self::examine`] has returned `true`.
    fn settle(
        &mut self,
        budget: usize,
        statuses: &mut AHashMap<Arc<str>, StoredBatchStatus<D>>,
        batch_digests: &mut AHashMap<Arc<str>, Vec<D>>,
        payments: &mut Payments<D>,
        pending_waiters: &mut AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>>,
    ) -> bool {
        let mut spent = 0usize;
        while spent < budget {
            let Some(batch_id) = self.unsettled.pop() else {
                return true;
            };
            let digests = batch_digests
                .get(batch_id.as_ref())
                .expect("batch is still subscribed");
            spent = spent.saturating_add(digests.len().max(1));
            let Some(status) = batch_status_from_outcomes(digests, payments) else {
                continue;
            };
            let stored = statuses
                .get_mut(batch_id.as_ref())
                .expect("active batch has a status");
            *stored = status;
            send_pending_waiters(pending_waiters, &batch_id, stored);
            forget_batch(&batch_id, batch_digests, payments, pending_waiters);
        }
        self.unsettled.is_empty()
    }
}

/// Moves already queued messages into `backlog`, up to [`MAX_BACKLOG`].
fn fill_backlog<T>(backlog: &mut VecDeque<T>, rx: &mut mpsc::Receiver<T>) {
    while backlog.len() < MAX_BACKLOG {
        let Ok(message) = rx.try_recv() else {
            break;
        };
        backlog.push_back(message);
    }
}

/// Serves every proposal request queued in the mailbox or `backlog`, leaving
/// other messages in `backlog` in arrival order.
fn serve_queued_proposals<C, P, H>(
    backlog: &mut VecDeque<Message<C, P, H>>,
    rx: &mut mpsc::Receiver<Message<C, P, H>>,
    foreground_pool: &mut PoolLane<H>,
    background_pool: &mut PoolLane<H>,
    proposed: &mut VecDeque<ProposedBatch<H::Digest>>,
    max_propose_bytes: usize,
) where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fill_backlog(backlog, rx);
    while let Some(index) = backlog
        .iter()
        .position(|message| matches!(message, Message::Propose { .. }))
    {
        let Some(Message::Propose {
            height,
            filled,
            response,
        }) = backlog.remove(index)
        else {
            unreachable!("the position must hold a proposal request");
        };
        let batch_txs = pop_proposal(
            foreground_pool,
            background_pool,
            proposed,
            height,
            filled,
            max_propose_bytes,
        );
        response.send_lossy(batch_txs);
    }
}

/// Builds the pool entry of a submission's transactions not already known, recording their
/// digests as known.
fn new_entry<H>(
    transactions: Vec<VerifiedTransaction<H>>,
    payments: &mut Payments<H::Digest>,
) -> PoolEntry<H>
where
    H: Hasher,
    H::Digest: Copy + Eq + Hash,
{
    let mut entry = PoolEntry {
        transactions: Vec::with_capacity(transactions.len()),
        digests: Vec::with_capacity(transactions.len()),
        total_bytes: 0,
        block_bytes: 0,
    };
    for transaction in transactions {
        let digest = *transaction.message_digest();
        let payment = payments.entry(digest).or_default();
        if payment.in_flight {
            continue;
        }
        payment.in_flight = true;
        entry.total_bytes += transaction.encode_size();
        entry.digests.push(digest);
        entry
            .transactions
            .push(LazySignedTransaction::new(transaction));
    }
    entry.block_bytes = entry.total_bytes;
    entry
}

/// Undo only the reservations made by the refused submission.
fn rollback<D: Eq + Hash>(digests: &[D], payments: &mut Payments<D>) {
    for digest in digests {
        let payment = payments.get_mut(digest).expect("payment was reserved");
        payment.in_flight = false;
        if payment.batches.is_empty() {
            payments.remove(digest);
        }
    }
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
            account_reader,
        } = self;

        let background_capacity = max_pool_bytes - max_propose_bytes;
        let background_bytes = Arc::new(AtomicUsize::new(0));
        let app_state = Arc::new(http::AppState {
            mailbox,
            namespace,
            max_batch_bytes: max_propose_bytes,
            background_capacity,
            background_bytes: background_bytes.clone(),
            strategy: strategy.clone(),
            account_reader,
            background_waiter: tokio::sync::Mutex::new(()),
            ingress_permits: Arc::new(Semaphore::new(
                http::INGRESS_PERMITS.load(Ordering::Relaxed),
            )),
        });
        let app = http::router::<C, P, H, St>(app_state);
        let _http_handle = context.as_present().child("http").spawn(|_| async {
            let _ = axum::serve(listener, app).await;
        });

        let mut proposed: VecDeque<ProposedBatch<H::Digest>> = VecDeque::new();
        let mut statuses: AHashMap<Arc<str>, StoredBatchStatus<H::Digest>> = AHashMap::new();
        let mut status_order = VecDeque::new();
        let mut batch_digests: AHashMap<Arc<str>, Vec<H::Digest>> = AHashMap::new();
        let mut payments = Payments::new();
        let mut pending_waiters: AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>> =
            AHashMap::new();

        // With proposal priority on, everything already queued is taken first and a proposal
        // request among it is served before the rest, and block reports pause between bounded
        // slices to serve proposal requests that arrive meanwhile.
        let prioritize = http::PROPOSE_PRIORITY.load(Ordering::Relaxed);
        let report_slice = if prioritize {
            REPORT_SLICE_DIGESTS
        } else {
            usize::MAX
        };
        let mut backlog: VecDeque<Message<C, P, H>> = VecDeque::new();
        loop {
            background_bytes.store(background_pool.bytes, Ordering::Relaxed);
            if backlog.is_empty() {
                let Some(message) = rx.recv().await else {
                    break;
                };
                backlog.push_back(message);
            }
            if prioritize {
                fill_backlog(&mut backlog, &mut rx);
            }
            let next = if prioritize {
                backlog
                    .iter()
                    .position(|message| matches!(message, Message::Propose { .. }))
                    .unwrap_or(0)
            } else {
                0
            };
            let message = backlog
                .remove(next)
                .expect("the backlog must hold a message");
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

                    let (mut entry, needs_pack) = transactions.reserve(&mut payments);
                    if !entry.transactions.is_empty()
                        && !can_admit_submission(
                            lane,
                            foreground_pool.bytes,
                            background_pool.bytes,
                            entry.total_bytes,
                            max_pool_bytes,
                            max_propose_bytes,
                        )
                    {
                        rollback(&entry.digests, &mut payments);

                        // A background batch that would fit the empty pool is refused only for
                        // lack of room right now. Its waiter is closed without an answer, which
                        // tells the submitter to retry the identical batch. Other refusals are
                        // final.
                        let retryable = lane == SubmissionLane::Background
                            && can_admit_submission(
                                lane,
                                0,
                                0,
                                entry.total_bytes,
                                max_pool_bytes,
                                max_propose_bytes,
                            );
                        if let Some(result) = result.filter(|_| !retryable) {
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
                    watch_batch(&batch_id, &digests, &mut payments);
                    batch_digests.insert(Arc::clone(&batch_id), digests);
                    for expired_id in expired {
                        forget_batch(
                            &expired_id,
                            &mut batch_digests,
                            &mut payments,
                            &mut pending_waiters,
                        );
                    }
                    if let Some(result) = result {
                        pending_waiters
                            .entry(Arc::clone(&batch_id))
                            .or_default()
                            .push(result);
                    }
                    if let Some(ingest_result) = ingest_result {
                        let _ = ingest_result.send(IngestStatus::Accepted);
                    }
                    if !entry.transactions.is_empty() {
                        if needs_pack {
                            entry.pack();
                        }
                        let pool = match lane {
                            SubmissionLane::Foreground => &mut foreground_pool,
                            SubmissionLane::Background => &mut background_pool,
                        };
                        pool.bytes += entry.total_bytes;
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
                    response.send_lossy(batch_txs);
                }
                Message::Report(Update::Block(block, acknowledgement)) => {
                    // Only this node's outstanding proposals consume the
                    // finalized-digest set (~1 in `participants` views), so
                    // the full-body decode is skipped otherwise. Adaptive
                    // scheduling may release a small block inline.
                    if proposed.is_empty() {
                        let work_size = block.inner().body.len();
                        drop(strategy.spawn(work_size, move |_: St| drop(block)));
                        acknowledgement.acknowledge();
                        continue;
                    }

                    let height = block.inner().header.height;
                    let work_size = block.inner().body.len();

                    // The block resolves the batches proposed so far. Requests served while it
                    // is in progress propose behind them.
                    let mut resolution =
                        ReportResolution::new(height, drop_grace_blocks, proposed.len());

                    // Deriving the finalized set decodes any transaction the
                    // application has not already materialized. The strategy
                    // schedules that work and block release together, but may
                    // run small jobs inline. With proposal priority on, requests
                    // arriving during an off-task extraction are served at once.
                    let extraction = strategy.spawn(work_size, move |_: St| {
                        block
                            .inner()
                            .body
                            .iter()
                            .filter_map(|tx| tx.get().map(|tx| *tx.message_digest()))
                            .collect::<AHashSet<H::Digest>>()
                    });
                    let finalized = if prioritize {
                        let mut extraction = pin!(extraction);
                        loop {
                            let received = {
                                let receive = pin!(rx.recv());
                                match select(extraction.as_mut(), receive).await {
                                    Either::Left((finalized, _)) => break finalized,
                                    Either::Right((received, _)) => received,
                                }
                            };
                            let Some(message) = received else {
                                break extraction.await;
                            };
                            backlog.push_back(message);
                            serve_queued_proposals(
                                &mut backlog,
                                &mut rx,
                                &mut foreground_pool,
                                &mut background_pool,
                                &mut proposed,
                                max_propose_bytes,
                            );
                        }
                    } else {
                        extraction.await
                    };

                    while !resolution.examine(
                        &mut proposed,
                        &finalized,
                        report_slice,
                        &mut payments,
                    ) {
                        serve_queued_proposals(
                            &mut backlog,
                            &mut rx,
                            &mut foreground_pool,
                            &mut background_pool,
                            &mut proposed,
                            max_propose_bytes,
                        );
                    }
                    while !resolution.settle(
                        report_slice,
                        &mut statuses,
                        &mut batch_digests,
                        &mut payments,
                        &mut pending_waiters,
                    ) {
                        serve_queued_proposals(
                            &mut backlog,
                            &mut rx,
                            &mut foreground_pool,
                            &mut background_pool,
                            &mut proposed,
                            max_propose_bytes,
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
        Actor, ActorReceiver, Config, DigestOutcome, IngestStatus, Mailbox, Message, Payment,
        Payments, PoolEntry, PoolLane, ProposedBatch, ReportResolution, StoredBatchStatus,
        SubmissionLane, TxStatus, batch_status_from_outcomes, can_admit_submission, forget_batch,
        ingest_status_from_batch, new_entry, pop_lane_proposal, pop_proposal, remember_status,
        resolve_proposed_batches, rollback, serve_queued_proposals, status_for_finalized_block,
        watch_batch,
    };
    use ahash::{AHashMap, AHashSet};
    use commonware_codec::{Encode as _, EncodeSize as _};
    use commonware_cryptography::blake3;
    use commonware_cryptography_blake3::Blake3;
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_runtime::Runner as _;
    use constantinople_primitives::{
        LazySignedTransaction, TRANSACTION_NAMESPACE, Transaction, VerifiedTransaction,
        epoch::Identity,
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
            let (mailbox, receiver) = Mailbox::<blake3::Digest, Identity, Blake3>::channel(1);
            let config = Config {
                max_pool_bytes: 1_000,
                max_propose_bytes: 1_000,
                namespace: TRANSACTION_NAMESPACE,
                drop_grace_blocks: 2,
                strategy: Sequential,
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
            ingest_status_from_batch::<blake3::Digest>(&StoredBatchStatus::Accepted),
            IngestStatus::Accepted,
        );
        assert_eq!(
            ingest_status_from_batch::<blake3::Digest>(&StoredBatchStatus::Finalized { height: 7 }),
            IngestStatus::Accepted,
        );
        assert_eq!(
            ingest_status_from_batch(&StoredBatchStatus::PartiallyFinalized {
                height: 7,
                included: vec![blake3::Digest::from([1; 32])],
                filtered: vec![blake3::Digest::from([2; 32])],
            }),
            IngestStatus::Dropped,
        );
        assert_eq!(
            ingest_status_from_batch::<blake3::Digest>(&StoredBatchStatus::Dropped),
            IngestStatus::Dropped,
        );
    }

    #[test]
    fn partial_finalization_reports_filtered_digests() {
        let mut rng = StdRng::from_seed([7; 32]);
        let first = blake3::Digest::random(&mut rng);
        let second = blake3::Digest::random(&mut rng);
        let third = blake3::Digest::random(&mut rng);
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
        let first = blake3::Digest::random(&mut rng);
        let second = blake3::Digest::random(&mut rng);
        let digests = vec![first, second];
        let finalized = [first, second].into_iter().collect::<AHashSet<_>>();

        let status = status_for_finalized_block(11, &digests, &finalized);

        assert_eq!(status, Some(TxStatus::Finalized { height: 11 }));
    }

    #[test]
    fn prepared_submissions_charge_only_fresh_payments_and_preserve_all_receipts() {
        // Admit a middle payment, then repeat it and another payment in one submission.
        let txs = signed_transactions(1, 4);
        let submitted = vec![
            txs[0].clone(),
            txs[1].clone(),
            txs[0].clone(),
            txs[2].clone(),
            txs[3].clone(),
        ];
        let mut payments = Payments::new();
        let (first, _) = super::Submitted::verified(vec![txs[1].clone()]);
        let (_, repack) = first.reserve(&mut payments);
        assert!(!repack);
        let (prepared, receipts) = super::Submitted::verified(submitted.clone());
        assert_eq!(receipts, digests_of(&submitted));

        // Check which bytes survive and what capacity they consume.
        let (mut entry, repack) = prepared.reserve(&mut payments);
        assert!(repack);
        entry.pack();
        let expected = vec![txs[0].clone(), txs[2].clone(), txs[3].clone()];
        assert_eq!(entry.digests, digests_of(&expected));
        assert_eq!(
            entry.total_bytes,
            entry
                .transactions
                .iter()
                .map(|tx| tx.encode_size())
                .sum::<usize>()
        );
        assert_eq!(
            entry.block_bytes,
            LazySignedTransaction::block_bytes(&entry.transactions)
        );
        for (actual, original) in entry.transactions.iter().zip(&expected) {
            assert_eq!(actual.encoded_signed_transaction(), original.encode());
        }

        // Refusal releases only this admission. The earlier reservation survives.
        rollback(&entry.digests, &mut payments);
        assert_eq!(payments.len(), 1);
        assert!(payments[&receipts[1]].in_flight);
        let (retry, _) = super::Submitted::verified(submitted);
        let (retried, _) = retry.reserve(&mut payments);
        assert_eq!(retried.digests, entry.digests);
    }

    #[test]
    fn new_transactions_filters_duplicate_digests() {
        let signer = constantinople_primitives::fixtures::wallet(1);
        let recipient = constantinople_primitives::fixtures::wallet(2).public_key();
        let transaction = Transaction::new(
            signer.public_key(),
            recipient,
            NonZeroU64::new(1).expect("non-zero"),
        )
        .seal_and_sign(&signer, TRANSACTION_NAMESPACE, &mut Blake3::default())
        .unwrap();
        let duplicate = transaction.clone();
        let mut known = Payments::new();

        let entry = new_entry(vec![transaction, duplicate], &mut known);

        assert_eq!(entry.transactions.len(), 1);
        assert_eq!(entry.digests.len(), 1);
        assert_eq!(known.len(), 1);
    }

    fn submitted<D: Copy + Eq + std::hash::Hash>(digests: &[D]) -> Payments<D> {
        let mut payments = digests
            .iter()
            .map(|d| {
                (
                    *d,
                    Payment {
                        in_flight: true,
                        ..Payment::default()
                    },
                )
            })
            .collect();
        watch_batch(&Arc::from("original"), digests, &mut payments);
        payments
    }

    #[test]
    fn repeated_digests_keep_one_watcher_per_submission() {
        let first: Arc<str> = "original".into();
        let second: Arc<str> = "second".into();
        let mut batches = AHashMap::new();

        // Repeated positions belong to the same submission, even across other digests.
        let mut payments = submitted(&[1, 2, 1]);
        watch_batch(&second, &[1, 1], &mut payments);
        assert_eq!(
            payments[&1].batches.as_slice(),
            &[first.clone(), second.clone()]
        );
        batches.insert(first.clone(), vec![1, 2, 1]);
        batches.insert(second.clone(), vec![1, 1]);

        // A shared outcome survives until the last interested batch leaves.
        for p in payments.values_mut() {
            p.in_flight = false;
            p.outcome = Some(DigestOutcome::Dropped);
        }
        let mut waiters = AHashMap::new();
        forget_batch(&first, &mut batches, &mut payments, &mut waiters);
        assert_eq!(payments[&1].batches.as_slice(), &[second.clone()]);
        assert_eq!(payments[&1].outcome, Some(DigestOutcome::Dropped));
        assert!(!payments.contains_key(&2));
        forget_batch(&second, &mut batches, &mut payments, &mut waiters);
        assert!(payments.is_empty());
    }

    #[test]
    fn evicting_a_receipt_keeps_the_proposal_until_it_resolves() {
        let mut payments = submitted(&[1]);
        let mut batches = [(Arc::from("original"), vec![1])].into_iter().collect();
        let mut waiters = AHashMap::new();

        // The receipt cache can evict a batch while its proposal is still pending.
        forget_batch("original", &mut batches, &mut payments, &mut waiters);
        assert!(payments[&1].in_flight);
        assert!(payments[&1].batches.is_empty());

        // The block releases the in-flight entry even without any remaining clients.
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![1],
        }]);
        resolve_proposed_batches(
            &mut proposed,
            &[1].into_iter().collect(),
            2,
            3,
            &mut payments,
        );
        assert!(payments.is_empty());
    }

    #[test]
    fn refused_retry_preserves_the_original_batch() {
        let mut state = submitted(&[1, 2]);
        let completed = DigestOutcome::Finalized { height: 5 };
        state.get_mut(&1).unwrap().outcome = Some(completed);

        // The retry reserved the first payment and a fresh third payment.
        state.insert(
            3,
            Payment {
                in_flight: true,
                ..Payment::default()
            },
        );
        rollback(&[1, 3], &mut state);

        // A refusal releases both reservations and leaves the older receipt intact.
        assert!(!state[&1].in_flight);
        assert_eq!(state[&1].outcome, Some(completed));
        assert_eq!(state[&1].batches.len(), 1);
        assert!(state[&2].in_flight);
        assert!(!state.contains_key(&3));
    }

    #[test]
    fn batch_status_waits_for_duplicate_digest_outcomes() {
        let mut rng = StdRng::from_seed([11; 32]);
        let first = blake3::Digest::random(&mut rng);
        let second = blake3::Digest::random(&mut rng);
        let digests = vec![first, second];
        let mut outcomes = submitted(&digests);
        outcomes.get_mut(&first).unwrap().outcome = Some(DigestOutcome::Finalized { height: 7 });

        let status = batch_status_from_outcomes(&digests, &outcomes);

        assert_eq!(status, None);
    }

    #[test]
    fn batch_status_reports_partially_finalized_duplicate_batch() {
        let mut rng = StdRng::from_seed([13; 32]);
        let first = blake3::Digest::random(&mut rng);
        let second = blake3::Digest::random(&mut rng);
        let digests = vec![first, second];
        let mut outcomes = submitted(&digests);
        outcomes.get_mut(&first).unwrap().outcome = Some(DigestOutcome::Finalized { height: 7 });
        outcomes.get_mut(&second).unwrap().outcome = Some(DigestOutcome::Dropped);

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
        let filtered = blake3::Digest::random(&mut rng);
        let reused = blake3::Digest::random(&mut rng);
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![filtered, reused],
        }]);
        let mut known = submitted(&[filtered, reused]);

        // The parent block (containing the filtered digest) finalizes first.
        let parent_body: AHashSet<_> = [filtered].into_iter().collect();
        resolve_proposed_batches(&mut proposed, &parent_body, 2, 10, &mut known);
        assert_eq!(proposed.len(), 1, "remainder must stay outstanding");
        assert_eq!(proposed[0].digests, vec![reused]);
        assert_eq!(
            batch_status_from_outcomes(&[filtered, reused], &known),
            None,
            "batch must not resolve until the remainder settles"
        );

        // The reuse block (containing the remainder) finalizes next.
        let reuse_body: AHashSet<_> = [reused].into_iter().collect();
        resolve_proposed_batches(&mut proposed, &reuse_body, 3, 10, &mut known);
        assert!(proposed.is_empty());
        assert!(known.values().all(|payment| !payment.in_flight));
        assert_eq!(
            batch_status_from_outcomes(&[filtered, reused], &known),
            Some(StoredBatchStatus::Finalized { height: 3 }),
            "both digests finalized, split across blocks"
        );
    }

    /// A remainder that never finalizes still ages out at the grace bound.
    #[test]
    fn split_selection_remainder_drops_after_grace() {
        let mut rng = StdRng::from_seed([19; 32]);
        let included = blake3::Digest::random(&mut rng);
        let dead = blake3::Digest::random(&mut rng);
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![included, dead],
        }]);
        let mut known = submitted(&[included, dead]);

        let first_body: AHashSet<_> = [included].into_iter().collect();
        resolve_proposed_batches(&mut proposed, &first_body, 2, 3, &mut known);
        assert_eq!(proposed.len(), 1);

        // Nothing includes the remainder; grace (height 2 + 3) expires it.
        let empty_body = AHashSet::new();
        resolve_proposed_batches(&mut proposed, &empty_body, 5, 3, &mut known);
        assert!(proposed.is_empty());
        assert_eq!(
            batch_status_from_outcomes(&[included, dead], &known),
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
        let a = blake3::Digest::random(&mut rng);
        let b = blake3::Digest::random(&mut rng);

        // Full inclusion resolves immediately.
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![a, b],
        }]);
        let mut known = submitted(&[a, b]);
        let body: AHashSet<_> = [a, b].into_iter().collect();
        resolve_proposed_batches(&mut proposed, &body, 2, 10, &mut known);
        assert!(proposed.is_empty());
        assert_eq!(
            batch_status_from_outcomes(&[a, b], &known),
            Some(StoredBatchStatus::Finalized { height: 2 }),
        );

        // No inclusion within grace keeps the batch pending, then drops it.
        let c = blake3::Digest::random(&mut rng);
        let mut proposed = VecDeque::from([ProposedBatch {
            height: 2,
            digests: vec![c],
        }]);
        let mut known = submitted(&[c]);
        resolve_proposed_batches(&mut proposed, &AHashSet::new(), 3, 3, &mut known);
        assert_eq!(proposed.len(), 1, "still within grace");
        resolve_proposed_batches(&mut proposed, &AHashSet::new(), 5, 3, &mut known);
        assert!(proposed.is_empty());
        assert_eq!(
            batch_status_from_outcomes(&[c], &known),
            Some(StoredBatchStatus::Dropped),
        );
    }

    fn total_bytes_for(transactions: &[VerifiedTransaction<Blake3>]) -> usize {
        transactions
            .iter()
            .map(|transaction| transaction.encode_size())
            .sum()
    }

    fn signed_transactions(seed: u64, txs: usize) -> Vec<VerifiedTransaction<Blake3>> {
        let signer = constantinople_primitives::fixtures::wallet(seed);
        let recipient = constantinople_primitives::fixtures::wallet(seed + 100).public_key();
        (0..txs as u64)
            .map(|_| {
                Transaction::new(
                    signer.public_key(),
                    recipient,
                    NonZeroU64::new(1).expect("non-zero"),
                )
                .seal_and_sign(&signer, TRANSACTION_NAMESPACE, &mut Blake3::default())
                .unwrap()
            })
            .collect()
    }

    fn pool_entry(seed: u64, txs: usize, total_bytes: usize) -> PoolEntry<Blake3> {
        let transactions = signed_transactions(seed, txs);
        PoolEntry {
            digests: transactions.iter().map(|tx| *tx.message_digest()).collect(),
            transactions: transactions
                .into_iter()
                .map(LazySignedTransaction::new)
                .collect(),
            total_bytes,
            block_bytes: total_bytes,
        }
    }

    fn digest_of(transaction: &LazySignedTransaction<Blake3>) -> blake3::Digest {
        *transaction
            .get()
            .expect("pooled transactions are decoded")
            .message_digest()
    }

    #[test]
    fn packed_proposal_accounts_for_the_detached_tail() {
        use commonware_codec::Decode;
        use constantinople_primitives::{BlockBody, Wallet};

        // Measure the entry before splitting it across proposals.
        let payer = Wallet::new([97; 32]);
        let payee = Wallet::new([101; 32]).public_key();
        let signed = (0..5)
            .map(|i| payer.sign_reserved(i, payee, NonZeroU64::MIN).unwrap())
            .collect();
        let mut entry = new_entry(signed, &mut Payments::new());
        entry.pack();
        let digests = entry.digests.clone();
        let total = entry.total_bytes;
        let encoded = entry.block_bytes;
        let budget = LazySignedTransaction::block_bytes(&entry.transactions[..3]);
        let last = LazySignedTransaction::block_bytes(&entry.transactions[3..]);
        assert!(budget + last > encoded);
        assert!(entry.take_prefix(1).is_none());

        // Cut after three transfers. Both portions must encode independently.
        let first = entry.take_prefix(budget).unwrap();
        assert_eq!(first.block_bytes, budget);
        assert_eq!(entry.block_bytes, last);
        assert_eq!(first.total_bytes + entry.total_bytes, total);
        assert_eq!(first.digests, digests[..3]);
        assert_eq!(entry.digests, digests[3..]);

        // Both sides must round-trip with an empty reference table.
        for portion in [first, entry] {
            let body = BlockBody::from(portion.transactions);
            let bytes = body.encode();
            assert_eq!(bytes.len(), portion.block_bytes + body.len().encode_size());
            let decoded = BlockBody::<Blake3>::decode_cfg(bytes, &(..=5).into()).unwrap();
            assert_eq!(decoded, body);
        }
    }

    #[test]
    fn proposal_splits_a_batch_without_settling_the_tail() {
        // A refill has room for the first two payments, one byte short of the third.
        let mut known = Payments::new();
        let mut entry = new_entry(signed_transactions(1, 3), &mut known);
        entry.pack();
        let original = entry.transactions[0].encoded_signed_transaction();
        let digests = entry.digests.clone();
        let budget = entry.block_bytes;
        let head_size = LazySignedTransaction::block_bytes(&entry.transactions[..2]);
        let tail = entry.transactions[2].encode_size();
        let mut pool = PoolLane {
            bytes: entry.total_bytes,
            entries: VecDeque::from([entry]),
        };
        let mut proposed = VecDeque::new();
        let (head, used) = pop_lane_proposal(&mut pool, &mut proposed, 5, 1, budget);
        assert_eq!(head.iter().map(digest_of).collect::<Vec<_>>(), digests[..2]);
        assert_eq!(used, head_size);
        assert_eq!(pool.bytes, tail);
        assert_eq!(pool.entries[0].digests, digests[2..]);
        assert_eq!(proposed[0].digests, digests[..2]);
        assert!(
            original.is_unique(),
            "neither half should retain the whole buffer"
        );

        // The prefix can finalize before the rest has even been proposed.
        watch_batch(&Arc::from("original"), &digests, &mut known);
        let mut report = |proposed: &mut VecDeque<_>, height, body: &[LazySignedTransaction<_>]| {
            resolve_proposed_batches(
                proposed,
                &body.iter().map(digest_of).collect(),
                height,
                3,
                &mut known,
            );
            batch_status_from_outcomes(&digests, &known)
        };
        assert_eq!(report(&mut proposed, 5, &head), None);
        assert!(proposed.is_empty());

        // The suffix has its own proposal height and completes the original submission.
        let (rest, used) = pop_lane_proposal(&mut pool, &mut proposed, 6, budget - tail, budget);
        assert_eq!(used, tail);
        assert_eq!(rest.iter().map(digest_of).collect::<Vec<_>>(), digests[2..]);
        assert_eq!(proposed[0].height, 6);
        assert_eq!(
            report(&mut proposed, 6, &rest),
            Some(StoredBatchStatus::Finalized { height: 6 })
        );
        assert!(proposed.is_empty());
        assert!(known.values().all(|payment| !payment.in_flight));
        assert!(pool.entries.is_empty());
        assert_eq!(pool.bytes, 0);
    }

    #[test]
    fn expiring_a_retry_cannot_undo_a_finalized_prefix() {
        // The first payment fits now. Its outcome stays live until the second settles.
        let payments = signed_transactions(1, 2);
        let digests = digests_of(&payments);
        let mut known = Payments::new();
        let mut entry = new_entry(payments.clone(), &mut known);
        entry.pack();
        let budget = entry.total_bytes;
        let filled = budget - entry.block_bytes + 1;
        let mut background = PoolLane {
            entries: VecDeque::from([entry]),
            bytes: budget,
        };
        let mut proposed = VecDeque::new();
        let (prefix, _) = pop_lane_proposal(&mut background, &mut proposed, 5, filled, budget);
        assert_eq!(prefix.len(), 1);
        watch_batch(&Arc::from("original"), &digests, &mut known);
        resolve_proposed_batches(
            &mut proposed,
            &[digests[0]].into_iter().collect(),
            5,
            3,
            &mut known,
        );
        assert_eq!(batch_status_from_outcomes(&digests, &known), None);

        // Another submission repeats the finalized payment. Its proposal also takes the tail.
        let retry = new_entry(payments[..1].to_vec(), &mut known);
        watch_batch(&Arc::from("retry"), &retry.digests, &mut known);
        let mut foreground = PoolLane {
            bytes: retry.total_bytes,
            entries: VecDeque::from([retry]),
        };
        let body = pop_proposal(
            &mut foreground,
            &mut background,
            &mut proposed,
            6,
            0,
            budget,
        );
        assert_eq!(body.iter().map(digest_of).collect::<Vec<_>>(), digests);

        // That proposal loses. Only the second payment can expire at height nine.
        resolve_proposed_batches(&mut proposed, &AHashSet::new(), 9, 3, &mut known);
        assert_eq!(
            batch_status_from_outcomes(&digests, &known),
            Some(StoredBatchStatus::PartiallyFinalized {
                height: 5,
                included: vec![digests[0]],
                filtered: vec![digests[1]],
            })
        );
    }

    #[test]
    fn pop_proposal_respects_remaining_headroom() {
        let mut pool = PoolLane {
            entries: VecDeque::from([pool_entry(1, 2, 600), pool_entry(2, 1, 300)]),
            bytes: 900,
        };
        let mut proposed = VecDeque::new();

        // Even if a later entry fits, a short budget cannot skip the first payment.
        let first = pool.entries[0].transactions[0].encode_size();
        let (txs, selected_bytes) = pop_lane_proposal(&mut pool, &mut proposed, 5, 1, first);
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

            let first = pool.entries[0].transactions[0].encode_size();
            let (txs, selected_bytes) =
                pop_lane_proposal(&mut pool, &mut proposed, 5, filled, filled + first - 1);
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

    type TestMailbox = Mailbox<blake3::Digest, Identity, Blake3>;
    type ActorMessage = Message<blake3::Digest, Identity, Blake3>;

    /// Starts an actor with the given pool and proposal budgets.
    async fn start_test_actor(
        context: commonware_runtime::tokio::Context,
        max_pool_bytes: usize,
        max_propose_bytes: usize,
    ) -> (TestMailbox, mpsc::Sender<ActorMessage>, super::Handle<()>) {
        let (sender, rx) = mpsc::channel(8);
        let mailbox = Mailbox::new(sender.clone());
        let actor = Actor::new(
            context,
            Config {
                max_pool_bytes,
                max_propose_bytes,
                namespace: TRANSACTION_NAMESPACE,
                drop_grace_blocks: 3,
                strategy: Sequential,
            },
            mailbox.clone(),
            ActorReceiver { rx },
            Arc::new(OnceLock::new()),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        (mailbox, sender, actor.start(listener))
    }

    async fn propose(
        sender: &mpsc::Sender<ActorMessage>,
        height: u64,
    ) -> Vec<LazySignedTransaction<Blake3>> {
        let (response, result) = oneshot::channel();
        sender
            .send(Message::Propose {
                height,
                filled: 0,
                response,
            })
            .await
            .unwrap();
        result.await.unwrap()
    }

    #[test]
    fn actor_drops_oversized_batches_without_retaining_digests() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let transactions = signed_transactions(1, 2);
            let digests: Vec<_> = transactions.iter().map(|tx| *tx.message_digest()).collect();
            let max_propose_bytes = total_bytes_for(&transactions[..1]);
            let (mailbox, sender, _handle) =
                start_test_actor(context, total_bytes_for(&transactions), max_propose_bytes).await;

            let result = mailbox
                .try_submit(
                    "oversized-submit".into(),
                    digests.clone(),
                    transactions.clone(),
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

            let proposal = propose(&sender, 1).await;
            assert_eq!(proposal.len(), 1);
            assert_eq!(digest_of(&proposal[0]), digests[0]);
            assert_eq!(
                proposal[0].get().expect("decoded").encode_size(),
                max_propose_bytes
            );
        });
    }

    #[test]
    fn admitted_batch_serves_its_encoding_from_one_buffer() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let transactions = signed_transactions(1, 3);
            let digests = digests_of(&transactions);
            let (mailbox, sender, _handle) =
                start_test_actor(context, 1 << 20, total_bytes_for(&transactions)).await;

            // Admit the first transaction alone, then a batch that repeats it. The pool drops
            // the repeat, so the second entry holds the other two.
            for (batch_id, range) in [("first", 0..1), ("second", 0..3)] {
                let result = mailbox
                    .try_ingest(
                        batch_id.into(),
                        digests[range.clone()].to_vec(),
                        transactions[range].to_vec(),
                    )
                    .unwrap();
                assert!(matches!(result.await.unwrap(), IngestStatus::Accepted));
            }
            let proposal = propose(&sender, 1).await;
            assert_eq!(proposal.len(), 3);

            // Every served transaction encodes to the bytes of its decoded value.
            let served: Vec<_> = proposal
                .iter()
                .map(LazySignedTransaction::encoded_signed_transaction)
                .collect();
            for (bytes, transaction) in served.iter().zip(&transactions) {
                assert_eq!(bytes, &transaction.encode());
            }

            // The second entry's transactions lie back to back in a buffer nothing else holds.
            assert_eq!(served[1].as_ptr_range().end, served[2].as_ptr());
            drop(proposal);
            let [_, second, third] = served.try_into().unwrap();
            drop(second);
            assert!(third.is_unique());
        });
    }

    fn digests_of(transactions: &[VerifiedTransaction<Blake3>]) -> Vec<blake3::Digest> {
        transactions
            .iter()
            .map(|transaction| *transaction.message_digest())
            .collect()
    }

    fn submit(
        mailbox: &TestMailbox,
        lane: SubmissionLane,
        batch_id: &str,
        transactions: &[VerifiedTransaction<Blake3>],
    ) -> oneshot::Receiver<TxStatus> {
        mailbox
            .try_submit_in_lane(
                lane,
                batch_id.into(),
                digests_of(transactions),
                transactions.to_vec(),
            )
            .unwrap()
    }

    #[test]
    fn background_refused_for_room_is_retryable_without_residue() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let batches: Vec<_> = (1..=3).map(|seed| signed_transactions(seed, 2)).collect();
            let batch_bytes = total_bytes_for(&batches[0]);
            let background = SubmissionLane::Background;

            // The background lane holds two batches beside the foreground reserve.
            let (mailbox, sender, _handle) =
                start_test_actor(context, 3 * batch_bytes, batch_bytes).await;
            let _first = submit(&mailbox, background, "first", &batches[0]);
            let _second = submit(&mailbox, background, "second", &batches[1]);
            assert!(
                submit(&mailbox, background, "third", &batches[2])
                    .await
                    .is_err(),
                "a batch refused for lack of room gets no answer"
            );

            // A proposal frees room, and the identical batch is then admitted whole.
            let proposed = |proposal: Vec<LazySignedTransaction<Blake3>>| {
                proposal.iter().map(digest_of).collect::<Vec<_>>()
            };
            assert_eq!(proposed(propose(&sender, 1).await), digests_of(&batches[0]));
            let _third = submit(&mailbox, background, "third", &batches[2]);
            assert_eq!(proposed(propose(&sender, 2).await), digests_of(&batches[1]));
            assert_eq!(proposed(propose(&sender, 3).await), digests_of(&batches[2]));
        });
    }

    #[test]
    fn final_refusals_answer_dropped() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let batches: Vec<_> = (1..=4).map(|seed| signed_transactions(seed, 2)).collect();
            let batch_bytes = total_bytes_for(&batches[0]);
            let (mailbox, _sender, _handle) =
                start_test_actor(context, 3 * batch_bytes, batch_bytes).await;
            let _first = submit(&mailbox, SubmissionLane::Background, "first", &batches[0]);
            let _second = submit(&mailbox, SubmissionLane::Background, "second", &batches[1]);
            let _third = submit(&mailbox, SubmissionLane::Foreground, "third", &batches[2]);

            // A foreground batch without room and a background batch that cannot fit the empty
            // lane are both refused for good.
            let fourth = submit(&mailbox, SubmissionLane::Foreground, "fourth", &batches[3]);
            let oversized = submit(
                &mailbox,
                SubmissionLane::Background,
                "oversized",
                &signed_transactions(5, 4),
            );

            assert_eq!(fourth.await.unwrap(), TxStatus::Dropped);
            assert_eq!(oversized.await.unwrap(), TxStatus::Dropped);
        });
    }

    #[test]
    fn foreground_consumes_proposal_before_background() {
        let foreground_entry = pool_entry(4, 1, 1_000);
        let foreground_digest = foreground_entry.digests[0];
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
        assert_eq!(digest_of(&transactions[0]), foreground_digest);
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
        // The prefix check reads the encoded payment even when an entry holds only one.
        let bytes =
            LazySignedTransaction::new(signed_transactions(8, 1).pop().unwrap()).encode_size();
        for filled in [0, 100] {
            let mut foreground_pool = PoolLane {
                entries: VecDeque::from([pool_entry(8, 1, bytes)]),
                bytes,
            };
            let mut background_pool = PoolLane {
                entries: VecDeque::from([pool_entry(9, 1, bytes)]),
                bytes,
            };
            let mut proposed = VecDeque::new();

            let transactions = pop_proposal(
                &mut foreground_pool,
                &mut background_pool,
                &mut proposed,
                5,
                filled,
                filled + 2 * bytes - 1,
            );
            assert_eq!(transactions.len(), 1);
            assert_eq!(foreground_pool.bytes, 0);
            assert_eq!(background_pool.bytes, bytes);
            assert_eq!(background_pool.entries.len(), 1);
            assert_eq!(proposed.len(), 1);

            let transactions = pop_proposal(
                &mut foreground_pool,
                &mut background_pool,
                &mut proposed,
                5,
                filled + bytes,
                filled + 2 * bytes,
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

    type TestDigest = blake3::Digest;

    /// Actor bookkeeping just before a block report: six submitted batches, four of them
    /// proposed and two still pooled, with a waiter on each.
    struct ReportFixture {
        foreground: PoolLane<Blake3>,
        background: PoolLane<Blake3>,
        proposed: VecDeque<ProposedBatch<TestDigest>>,
        finalized: AHashSet<TestDigest>,
        payments: Payments<TestDigest>,
        statuses: AHashMap<Arc<str>, StoredBatchStatus<TestDigest>>,
        status_order: VecDeque<Arc<str>>,
        batch_digests: AHashMap<Arc<str>, Vec<TestDigest>>,
        waiters: AHashMap<Arc<str>, Vec<oneshot::Sender<TxStatus>>>,
        receivers: Vec<(Arc<str>, oneshot::Receiver<TxStatus>)>,
    }

    /// Height of the reported block.
    const REPORT_HEIGHT: u64 = 4;

    /// Grace window, after which batches proposed at height 1 drop at the report.
    const REPORT_GRACE: u64 = 3;

    /// Builds the same [`ReportFixture`] on every call.
    fn report_fixture() -> ReportFixture {
        let mut rng = StdRng::from_seed([29; 32]);
        let [a, b, c, d, e, f] = std::array::from_fn(|_| TestDigest::random(&mut rng));
        let pooled = pool_entry(7, 2, 300);
        let pooled_tail = pool_entry(8, 1, 300);

        // The block finalizes one whole proposed batch, half of another, and the first digest
        // of a still-pooled batch (another validator included the same transaction).
        let finalized: AHashSet<_> = [a, b, c, pooled.digests[0]].into_iter().collect();
        let proposed = VecDeque::from([
            ProposedBatch {
                height: 2,
                digests: vec![a, b],
            },
            ProposedBatch {
                height: 2,
                digests: vec![c, d],
            },
            ProposedBatch {
                height: 1,
                digests: vec![e],
            },
            ProposedBatch {
                height: 3,
                digests: vec![f],
            },
        ]);
        let submissions: Vec<(&str, Vec<TestDigest>)> = vec![
            ("finalized", vec![a, b]),
            ("partial", vec![c, d]),
            ("expired", vec![e]),
            ("pending", vec![f]),
            ("pooled", pooled.digests.clone()),
            ("pooled-tail", pooled_tail.digests.clone()),
        ];

        let mut fixture = ReportFixture {
            foreground: PoolLane {
                entries: VecDeque::new(),
                bytes: 0,
            },
            background: PoolLane::new(),
            proposed,
            finalized,
            payments: Payments::new(),
            statuses: AHashMap::new(),
            status_order: VecDeque::new(),
            batch_digests: AHashMap::new(),
            waiters: AHashMap::new(),
            receivers: Vec::new(),
        };
        for (batch_id, digests) in submissions {
            // Record each submission as the actor's Submit handler does.
            let batch_id: Arc<str> = batch_id.into();
            remember_status(
                &mut fixture.statuses,
                &mut fixture.status_order,
                Arc::clone(&batch_id),
                StoredBatchStatus::Accepted,
            );
            for d in &digests {
                fixture.payments.entry(*d).or_default().in_flight = true;
            }
            watch_batch(&batch_id, &digests, &mut fixture.payments);
            fixture.batch_digests.insert(Arc::clone(&batch_id), digests);
            let (waiter, receiver) = oneshot::channel();
            fixture
                .waiters
                .entry(Arc::clone(&batch_id))
                .or_default()
                .push(waiter);
            fixture.receivers.push((batch_id, receiver));
        }
        for entry in [pooled, pooled_tail] {
            fixture.foreground.bytes += entry.total_bytes;
            fixture.foreground.entries.push_back(entry);
        }
        fixture
    }

    /// Everything a caller can observe of a [`ReportFixture`], in a comparable form. Status
    /// insertion order among one report's batches follows hash-set order, so it is compared
    /// as a set.
    #[derive(Debug, PartialEq)]
    struct ReportOutcome {
        proposed: Vec<(u64, Vec<TestDigest>)>,
        pool: Vec<Vec<TestDigest>>,
        pool_bytes: usize,
        known: Vec<TestDigest>,
        outcomes: Vec<(TestDigest, DigestOutcome)>,
        statuses: Vec<(String, StoredBatchStatus<TestDigest>)>,
        status_order: Vec<String>,
        batch_digests: Vec<(String, Vec<TestDigest>)>,
        watchers: Vec<(TestDigest, Vec<String>)>,
        waiting: Vec<String>,
        notified: Vec<(String, Option<TxStatus>)>,
        served: Vec<TestDigest>,
    }

    fn observe(
        mut fixture: ReportFixture,
        served: &[LazySignedTransaction<Blake3>],
    ) -> ReportOutcome {
        fn sorted<T: Ord>(mut items: Vec<T>) -> Vec<T> {
            items.sort();
            items
        }
        ReportOutcome {
            proposed: fixture
                .proposed
                .iter()
                .map(|batch| (batch.height, batch.digests.clone()))
                .collect(),
            pool: fixture
                .foreground
                .entries
                .iter()
                .map(|entry| entry.digests.clone())
                .collect(),
            pool_bytes: fixture.foreground.bytes,
            known: sorted(
                fixture
                    .payments
                    .iter()
                    .filter_map(|(d, p)| p.in_flight.then_some(*d))
                    .collect(),
            ),
            outcomes: {
                let mut outcomes: Vec<_> = fixture
                    .payments
                    .iter()
                    .filter_map(|(d, p)| p.outcome.map(|o| (*d, o)))
                    .collect();
                outcomes.sort_by_key(|(digest, _)| *digest);
                outcomes
            },
            statuses: {
                let mut statuses: Vec<_> = fixture
                    .statuses
                    .iter()
                    .map(|(id, status)| (id.to_string(), status.clone()))
                    .collect();
                statuses.sort_by(|left, right| left.0.cmp(&right.0));
                statuses
            },
            status_order: sorted(
                fixture
                    .status_order
                    .iter()
                    .map(|id| id.to_string())
                    .collect(),
            ),
            batch_digests: sorted(
                fixture
                    .batch_digests
                    .iter()
                    .map(|(id, digests)| (id.to_string(), digests.clone()))
                    .collect(),
            ),
            watchers: sorted(
                fixture
                    .payments
                    .iter()
                    .map(|(digest, p)| {
                        (*digest, p.batches.iter().map(|id| id.to_string()).collect())
                    })
                    .collect(),
            ),
            waiting: sorted(fixture.waiters.keys().map(|id| id.to_string()).collect()),
            notified: fixture
                .receivers
                .iter_mut()
                .map(|(id, receiver)| (id.to_string(), receiver.try_recv().ok()))
                .collect(),
            served: served.iter().map(digest_of).collect(),
        }
    }

    /// Advances a report one slice of `budget` digests, examining before settling. Returns
    /// whether the report is complete.
    fn report_slice(
        fixture: &mut ReportFixture,
        resolution: &mut ReportResolution<TestDigest>,
        budget: usize,
    ) -> bool {
        if !resolution.examine(
            &mut fixture.proposed,
            &fixture.finalized,
            budget,
            &mut fixture.payments,
        ) {
            return false;
        }
        resolution.settle(
            budget,
            &mut fixture.statuses,
            &mut fixture.batch_digests,
            &mut fixture.payments,
            &mut fixture.waiters,
        )
    }

    #[test]
    fn two_submissions_wait_on_the_same_payment() {
        for lands in [true, false] {
            let mut f = report_fixture();

            // Another client repeats a payment from each of the first two submissions.
            let a = f.proposed[0].digests[0];
            let d = f.proposed[1].digests[1];
            let id: Arc<str> = "overlap".into();
            let digests = vec![a, d, a];
            let (reply, mut pending) = oneshot::channel();
            remember_status(
                &mut f.statuses,
                &mut f.status_order,
                id.clone(),
                StoredBatchStatus::Accepted,
            );
            watch_batch(&id, &digests, &mut f.payments);
            f.batch_digests.insert(id.clone(), digests);
            f.waiters.insert(id.clone(), vec![reply]);

            // Height four includes a. Its first submitter gets a reply while this one waits.
            let mut report = ReportResolution::new(REPORT_HEIGHT, REPORT_GRACE, f.proposed.len());
            assert!(report_slice(&mut f, &mut report, usize::MAX));
            assert_eq!(
                f.statuses["finalized"],
                StoredBatchStatus::Finalized { height: 4 }
            );
            assert_eq!(f.statuses[&id], StoredBatchStatus::Accepted);
            assert_eq!(pending.try_recv(), Err(oneshot::error::TryRecvError::Empty));

            // Height five either includes d or expires it. Count both positions of a.
            f.finalized.clear();
            if lands {
                f.finalized.insert(d);
            }
            let mut report =
                ReportResolution::new(REPORT_HEIGHT + 1, REPORT_GRACE, f.proposed.len());
            assert!(report_slice(&mut f, &mut report, usize::MAX));
            if lands {
                assert_eq!(pending.try_recv(), Ok(TxStatus::Finalized { height: 5 }));
                assert_eq!(f.statuses[&id], StoredBatchStatus::Finalized { height: 5 });
            } else {
                assert_eq!(
                    pending.try_recv(),
                    Ok(TxStatus::PartiallyFinalized {
                        height: 4,
                        included: 2,
                        filtered: 1
                    })
                );
                assert_eq!(
                    f.statuses[&id],
                    StoredBatchStatus::PartiallyFinalized {
                        height: 4,
                        included: vec![a, a],
                        filtered: vec![d]
                    }
                );
            }
            assert!(!f.batch_digests.contains_key(&id));
            assert!(!f.waiters.contains_key(&id));
        }
    }

    fn serve_proposal(fixture: &mut ReportFixture) -> Vec<LazySignedTransaction<Blake3>> {
        pop_proposal(
            &mut fixture.foreground,
            &mut fixture.background,
            &mut fixture.proposed,
            REPORT_HEIGHT + 1,
            0,
            10_000,
        )
    }

    /// A proposal served between any two slices of a block report sees the same pool and
    /// leaves every status, outcome, waiter, known digest, and proposed batch as serving it
    /// after the whole report does.
    #[test]
    fn proposal_between_report_slices_matches_proposal_after_report() {
        // Resolve the whole report in one slice, then serve the proposal.
        let mut fixture = report_fixture();
        let mut resolution =
            ReportResolution::new(REPORT_HEIGHT, REPORT_GRACE, fixture.proposed.len());
        assert!(report_slice(&mut fixture, &mut resolution, usize::MAX));
        let served = serve_proposal(&mut fixture);
        let expected = observe(fixture, &served);

        // The serial order resolves the finalized and expired batches, leaves the partial and
        // pending ones outstanding, and keeps the newly proposed batch whole even though the
        // block holds one of its digests.
        let notified: AHashMap<_, _> = expected.notified.iter().cloned().collect();
        assert_eq!(
            notified["finalized"],
            Some(TxStatus::Finalized {
                height: REPORT_HEIGHT
            })
        );
        assert_eq!(notified["expired"], Some(TxStatus::Dropped));
        assert_eq!(notified["partial"], None);
        assert_eq!(notified["pending"], None);
        assert_eq!(expected.served.len(), 3, "both pooled batches are served");
        assert_eq!(expected.proposed.len(), 4);
        assert_eq!(expected.proposed[2].0, REPORT_HEIGHT + 1);
        assert_eq!(expected.proposed[2].1.len(), 2);

        // Count the slices a report takes at one digest per slice.
        let total = {
            let mut fixture = report_fixture();
            let mut resolution =
                ReportResolution::new(REPORT_HEIGHT, REPORT_GRACE, fixture.proposed.len());
            let mut total = 1;
            while !report_slice(&mut fixture, &mut resolution, 1) {
                total += 1;
            }
            total
        };
        assert_eq!(total, 6, "four batches to examine, then three to settle");

        // Serve the proposal after each possible number of slices. Serving before the first
        // slice is a proposal served while the finalized set is extracted.
        for serve_at in 0..=total {
            let mut fixture = report_fixture();
            let mut resolution =
                ReportResolution::new(REPORT_HEIGHT, REPORT_GRACE, fixture.proposed.len());
            let mut served = Vec::new();
            for slice in 0..=total {
                if slice == serve_at {
                    served = serve_proposal(&mut fixture);
                }
                if slice < total {
                    let done = report_slice(&mut fixture, &mut resolution, 1);
                    assert_eq!(done, slice + 1 == total);
                }
            }
            assert_eq!(
                observe(fixture, &served),
                expected,
                "serving the proposal after {serve_at} slices must not change the result"
            );
        }
    }

    /// Serving queued proposal requests answers every one, from the backlog and the mailbox,
    /// in arrival order, and leaves the other messages queued in arrival order.
    #[test]
    fn queued_proposals_are_served_ahead_of_other_messages() {
        type TestMessage = Message<TestDigest, Identity, Blake3>;
        let query = |batch_id: &str| -> TestMessage {
            let (response, _) = oneshot::channel();
            TestMessage::QueryStatus {
                batch_id: batch_id.into(),
                response,
            }
        };
        let mut fixture = report_fixture();
        let pooled: Vec<Vec<TestDigest>> = fixture
            .foreground
            .entries
            .iter()
            .map(|entry| entry.digests.clone())
            .collect();

        // Queue a query and a proposal request in the backlog, then a proposal request and a
        // query in the mailbox.
        let (first, mut first_result) = oneshot::channel();
        let (second, mut second_result) = oneshot::channel();
        let mut backlog = VecDeque::from([
            query("q1"),
            TestMessage::Propose {
                height: 5,
                filled: 0,
                response: first,
            },
        ]);
        let (sender, mut rx) = mpsc::channel(8);
        assert!(
            sender
                .try_send(TestMessage::Propose {
                    height: 6,
                    filled: 0,
                    response: second,
                })
                .is_ok()
        );
        assert!(sender.try_send(query("q2")).is_ok());

        // Each request takes one 300-byte pooled batch, in arrival order.
        serve_queued_proposals(
            &mut backlog,
            &mut rx,
            &mut fixture.foreground,
            &mut fixture.background,
            &mut fixture.proposed,
            300,
        );
        let digests = |served: Vec<LazySignedTransaction<Blake3>>| -> Vec<TestDigest> {
            served.iter().map(digest_of).collect()
        };
        assert_eq!(
            digests(
                first_result
                    .try_recv()
                    .expect("first proposal must be served")
            ),
            pooled[0]
        );
        assert_eq!(
            digests(
                second_result
                    .try_recv()
                    .expect("second proposal must be served")
            ),
            pooled[1]
        );
        let heights: Vec<u64> = fixture.proposed.iter().map(|batch| batch.height).collect();
        assert_eq!(heights, vec![2, 2, 1, 3, 5, 6]);

        // The queries stay queued in arrival order and the mailbox is drained.
        let queued: Vec<String> = backlog
            .iter()
            .map(|message| match message {
                TestMessage::QueryStatus { batch_id, .. } => batch_id.clone(),
                _ => panic!("only queries must remain queued"),
            })
            .collect();
        assert_eq!(queued, vec!["q1", "q2"]);
        assert!(rx.try_recv().is_err());
    }
}
