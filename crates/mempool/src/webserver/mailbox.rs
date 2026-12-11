//! Mailbox for the mempool webserver actor.

use super::actor::{IngestStatus, StoredBatchStatus, TxStatus};
use crate::TransactionSource;
use commonware_actor::Feedback;
use commonware_consensus::{Reporter, simplex::marshal::Update, types::Round};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_runtime::Spawner;
use commonware_utils::channel::fallible::AsyncFallibleExt;
use constantinople_primitives::{Header, LazySignedTransaction, SealedBlock, VerifiedTransaction};
use futures::future::BoxFuture;
use std::sync::Arc;
use tokio::sync::{
    mpsc::{self, error::TrySendError},
    oneshot,
};

/// Opaque receiver handle produced by [`Mailbox::channel`] and consumed by
/// [`Actor::new`](super::Actor::new).
pub struct ActorReceiver<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    pub(super) rx: mpsc::Receiver<Message<C, P, H>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SubmissionLane {
    Foreground,
    Background,
}

pub(super) enum Message<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    /// A batch of verified transactions submitted by an HTTP handler.
    Submit {
        lane: SubmissionLane,
        batch_id: String,
        digests: Vec<H::Digest>,
        transactions: Vec<VerifiedTransaction<H>>,
        result: Option<oneshot::Sender<TxStatus>>,
        ingest_result: Option<oneshot::Sender<IngestStatus>>,
    },
    /// HTTP asks for the latest known batch status.
    QueryStatus {
        batch_id: String,
        response: oneshot::Sender<Option<StoredBatchStatus<H::Digest>>>,
    },
    /// Consensus requests transactions for the next proposal. `filled` counts
    /// encoded signed transaction bytes already selected. The served batch
    /// stays within the remaining transaction budget.
    Propose {
        height: u64,
        filled: usize,
        response: oneshot::Sender<Vec<LazySignedTransaction<H>>>,
    },
    /// Consensus reports a finalized or tip block.
    Report(Update<SealedBlock<C, P, H>>),
}

/// Spawns the sends of reports that find the channel full.
#[derive(Clone)]
pub(super) struct Overflow(Arc<dyn Fn(BoxFuture<'static, ()>) + Send + Sync>);

impl Overflow {
    /// Runs each overflow send in its own task, a child of `context`.
    pub(super) fn new<E: Spawner>(context: E) -> Self {
        Self(Arc::new(move |send| {
            drop(context.child("report_overflow").spawn(move |_| send));
        }))
    }

    fn spawn(&self, send: BoxFuture<'static, ()>) {
        (self.0)(send);
    }
}

/// Handle to the mempool actor, used by HTTP handlers and the consensus layer.
pub struct Mailbox<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    sender: mpsc::Sender<Message<C, P, H>>,
    overflow: Overflow,
}

impl<C, P, H> Clone for Mailbox<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            overflow: self.overflow.clone(),
        }
    }
}

impl<C, P, H> Mailbox<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    pub(super) const fn new(sender: mpsc::Sender<Message<C, P, H>>, overflow: Overflow) -> Self {
        Self { sender, overflow }
    }

    /// Creates a new mailbox backed by a bounded channel of the given
    /// capacity, returning the mailbox handle and the receiver half.
    /// Reports that find the channel full are sent from tasks spawned as
    /// children of `context`, which must outlive the mailbox's reporters.
    ///
    /// Use this when the mailbox needs to exist before the [`Actor`](super::Actor)
    /// is constructed (e.g. to hand it to consensus as a transaction source).
    pub fn channel<E: Spawner>(capacity: usize, context: E) -> (Self, ActorReceiver<C, P, H>) {
        let (tx, rx) = mpsc::channel(capacity);
        (Self::new(tx, Overflow::new(context)), ActorReceiver { rx })
    }

    /// Non-blocking batch submission for HTTP handlers.
    ///
    /// On success, returns a receiver that resolves with the batch outcome
    /// once its block is fully finalized, partially finalized, or dropped.
    /// Returns `None` if the channel is full.
    pub fn try_submit(
        &self,
        batch_id: String,
        digests: Vec<H::Digest>,
        transactions: Vec<VerifiedTransaction<H>>,
    ) -> Option<oneshot::Receiver<TxStatus>> {
        self.try_submit_in_lane(SubmissionLane::Foreground, batch_id, digests, transactions)
    }

    pub(super) fn try_submit_in_lane(
        &self,
        lane: SubmissionLane,
        batch_id: String,
        digests: Vec<H::Digest>,
        transactions: Vec<VerifiedTransaction<H>>,
    ) -> Option<oneshot::Receiver<TxStatus>> {
        let (result_tx, result_rx) = oneshot::channel();
        self.sender
            .try_send(Message::Submit {
                lane,
                batch_id,
                digests,
                transactions,
                result: Some(result_tx),
                ingest_result: None,
            })
            .ok()
            .map(|()| result_rx)
    }

    /// Fast batch ingestion for relayers.
    ///
    /// Returns a receiver that resolves once the actor accepts or rejects the
    /// batch for proposal. Returns `None` if the channel is full.
    pub(super) fn try_ingest(
        &self,
        batch_id: String,
        digests: Vec<H::Digest>,
        transactions: Vec<VerifiedTransaction<H>>,
    ) -> Option<oneshot::Receiver<IngestStatus>> {
        let (result_tx, result_rx) = oneshot::channel();
        self.sender
            .try_send(Message::Submit {
                lane: SubmissionLane::Foreground,
                batch_id,
                digests,
                transactions,
                result: None,
                ingest_result: Some(result_tx),
            })
            .ok()
            .map(|()| result_rx)
    }

    /// Returns the latest known status for a submitted batch.
    pub(super) async fn query_status(
        &self,
        batch_id: String,
    ) -> Option<StoredBatchStatus<H::Digest>> {
        self.sender
            .request(|response| Message::QueryStatus { batch_id, response })
            .await
            .flatten()
    }
}

impl<C, P, H> TransactionSource<C, P, H> for Mailbox<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    async fn propose(
        &mut self,
        parent: &Header<C, H::Digest, P>,
        _round: Round,
        filled: usize,
    ) -> Vec<LazySignedTransaction<H>> {
        let height = parent.height + 1;
        self.sender
            .request(|response| Message::Propose {
                height,
                filled,
                response,
            })
            .await
            .expect("mempool actor mailbox closed")
    }
}

impl<C, P, H> Reporter for Mailbox<C, P, H>
where
    C: Digest + Send + 'static,
    P: PublicKey + Send + 'static,
    H: Hasher + Send + 'static,
    H::Digest: Send,
{
    type Activity = Update<SealedBlock<C, P, H>>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match self.sender.try_send(Message::Report(activity)) {
            Ok(()) => Feedback::Ok,
            Err(TrySendError::Full(message)) => {
                let sender = self.sender.clone();
                self.overflow.spawn(Box::pin(async move {
                    let _ = sender.send(message).await;
                }));
                Feedback::Backoff
            }
            Err(TrySendError::Closed(_)) => Feedback::Closed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Mailbox, Message};
    use commonware_actor::Feedback;
    use commonware_consensus::{
        Reporter as _,
        simplex::marshal::Update,
        types::{Height, Round},
    };
    use commonware_cryptography::{Hasher as _, sha256};
    use commonware_cryptography_curve25519::signing as ed25519;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};

    type TestMailbox = Mailbox<sha256::Digest, ed25519::VerifyingKey, sha256::Sha256>;

    fn tip(
        height: u64,
    ) -> Update<
        constantinople_primitives::SealedBlock<
            sha256::Digest,
            ed25519::VerifyingKey,
            sha256::Sha256,
        >,
    > {
        Update::Tip(
            Round::default(),
            Height::new(height),
            sha256::Sha256::hash(&[b"tip".as_slice()]),
        )
    }

    #[test]
    fn reports_that_find_the_channel_full_are_sent_in_order_later() {
        deterministic::Runner::default().start(|context| async move {
            let (mut mailbox, mut receiver) = TestMailbox::channel(1, context.child("mailbox"));

            // The first report fills the channel, so the second backs off.
            assert_eq!(mailbox.report(tip(1)), Feedback::Ok);
            assert_eq!(mailbox.report(tip(2)), Feedback::Backoff);

            // The backed-off report arrives once the channel has room.
            for expected in 1..=2 {
                match receiver.rx.recv().await {
                    Some(Message::Report(Update::Tip(_, height, _))) => {
                        assert_eq!(height.get(), expected);
                    }
                    _ => panic!("expected tip report {expected}"),
                }
            }

            drop(receiver);
            assert_eq!(mailbox.report(tip(3)), Feedback::Closed);
        });
    }
}
