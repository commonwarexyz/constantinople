//! Serialize admission decisions independently of HTTP request lifetimes.

use axum::http::StatusCode;
use commonware_codec::Encode;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_runtime::telemetry::metrics::{
    Counter, Histogram, MetricsExt as _, histogram::Buckets,
};
use commonware_storage::Context;
use constantinople_auth::{
    PublicKey, Submission,
    local::{
        Node,
        store::{AdmissionLog, Check},
    },
};
use constantinople_primitives::SignedTransaction;
use std::{num::NonZeroU16, sync::Arc};
use tokio::sync::{mpsc, oneshot};

/// A wider queue must not increase the work behind a single durability barrier.
const COMMIT_BATCHES: usize = 8;

/// A primary's private setup and the sole writer of its admission log.
pub struct LocalAdmission {
    pub(super) node: Arc<Node>,
    commits: mpsc::Sender<Commit>,
    wait: Histogram,
    screen_duration: Histogram,
    pressure: Counter,
    closed: Counter,
}

/// A local upload whose channel MAC and designated proposer were verified.
pub(super) struct Authenticated<'a, H: Hasher> {
    pub submission: &'a Submission<SignedTransaction<H>>,
    pub user: PublicKey,
    pub digest: [u8; 32],
}

/// Space for a durable decision, acquired before starting the CPU job.
pub(super) struct Slot(mpsc::OwnedPermit<Commit>);

struct Commit {
    checks: Vec<Check>,
    result: oneshot::Sender<bool>,
}

impl LocalAdmission {
    /// Requests screening, waiting for a permit, or queued at the writer.
    pub const DEFAULT_SLOTS: NonZeroU16 = commonware_utils::NZU16!(8);

    /// Start the writer on the HTTP server's Tokio runtime. Use a recovered log
    /// for this node and generation. A storage failure disables local admission
    /// until recovery, including for previously accepted requests.
    pub fn new<E: Context>(context: E, node: Arc<Node>, log: AdmissionLog<E>) -> Self {
        Self::with_slots(context, node, log, Self::DEFAULT_SLOTS)
    }

    /// Reserve up to `slots` requests before screening. The writer still takes
    /// at most eight ready batches per sync, without waiting to fill a group.
    pub fn with_slots<E: Context>(
        context: E,
        node: Arc<Node>,
        mut log: AdmissionLog<E>,
        slots: NonZeroU16,
    ) -> Self {
        let (commits, mut requests) = mpsc::channel::<Commit>(usize::from(slots.get()));
        let duration = context.histogram(
            "admission_duration",
            "Seconds to commit a group of local MAC admission batches",
            Buckets::NETWORK,
        );
        let batches = context.counter("admission_batches", "Local MAC batches durably decided");
        let writer = context.name();
        let _writer = tokio::spawn(async move {
            let mut group = Vec::with_capacity(COMMIT_BATCHES);
            while requests.recv_many(&mut group, COMMIT_BATCHES).await != 0 {
                // Drain only requests already waiting. Cancellation drops the
                // response receiver but never removes checks from this order.
                let (checks, replies): (Vec<_>, Vec<_>) = group
                    .drain(..)
                    .map(|commit| (commit.checks, commit.result))
                    .unzip();
                let started = std::time::Instant::now();
                match log.commit_many(checks).await {
                    Ok(grants) => {
                        duration.observe(started.elapsed().as_secs_f64());
                        batches.inc_by(grants.len() as u64);
                        for (reply, granted) in replies.into_iter().zip(grants) {
                            let _ = reply.send(granted);
                        }
                    }
                    Err(error) => {
                        tracing::error!(context = %writer.label, %error, "admission log failed");
                        break;
                    }
                }
            }
        });
        Self {
            node,
            commits,
            wait: context.histogram(
                "reservation_duration",
                "Seconds waiting for a local admission writer slot",
                Buckets::NETWORK,
            ),
            screen_duration: context.histogram(
                "screen_duration",
                "Seconds screening one local MAC batch across the ingress pool",
                Buckets::NETWORK,
            ),
            pressure: context.counter(
                "reservation_waits",
                "Requests queued because all admission slots were busy",
            ),
            closed: context.counter(
                "writer_closed",
                "Requests refused because the admission writer stopped",
            ),
        }
    }

    /// Wait asynchronously, without occupying a worker. A disconnect can
    /// cancel this wait. Once screening starts, the CPU job owns the slot.
    pub(super) async fn reserve(&self) -> Result<Slot, StatusCode> {
        let now = std::time::Instant::now();
        let slot = match self.commits.clone().try_reserve_owned() {
            Ok(slot) => slot,
            Err(error) => {
                self.pressure.inc();
                error.into_inner().reserve_owned().await.map_err(|_| {
                    self.closed.inc();
                    StatusCode::SERVICE_UNAVAILABLE
                })?
            }
        };
        self.wait.observe(now.elapsed().as_secs_f64());
        Ok(Slot(slot))
    }

    /// All envelopes have passed channel authentication. No screening
    /// verdict leaves the writer until the corresponding log sync completes.
    pub(super) fn screen<H: Hasher>(
        &self,
        slot: Slot,
        rows: Vec<Authenticated<'_, H>>,
        strategy: &impl Strategy,
    ) -> oneshot::Receiver<bool> {
        let now = std::time::Instant::now();
        let checks = strategy.map_collect_vec(rows, |row| Check {
            user: row.user,
            digest: row.digest,
            commitment: *row.submission.mac.as_bytes(),
            passes: self.node.screen(
                row.user,
                &row.submission.transaction.value().encode(),
                &row.submission.authenticator,
            ),
        });
        let (result, receipt) = oneshot::channel();
        slot.0.send(Commit { checks, result });
        self.screen_duration.observe(now.elapsed().as_secs_f64());
        receipt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{
        Metrics as _, Runner as _, Supervisor as _,
        buffer::paged::CacheRef,
        mocks::{DelayedSyncContext, PendingSyncs, next_pending_sync},
        telemetry::metrics::has_metric_value,
        tokio as runtime,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, Participant, test_rng};
    use constantinople_auth::{
        VerdictsConfig,
        local::{Network, NodeKeys, VALIDATORS},
    };
    use std::time::Duration;

    #[test]
    fn queued_batches_share_the_next_write_and_keep_separate_replies() {
        exercise_queue(None);
    }

    #[test]
    fn wider_queue_still_commits_at_most_eight_batches_at_once() {
        exercise_queue(Some(NZU16!(16)));
    }

    fn exercise_queue(slots: Option<NonZeroU16>) {
        runtime::Runner::default().start(move |context| async move {
            let pending = PendingSyncs::default();
            pending.unblock();
            let writer = DelayedSyncContext {
                inner: context.child("writer"),
                pending: pending.clone(),
            };
            let log = AdmissionLog::init(
                writer.child("log"),
                VerdictsConfig {
                    partition: "grouped_admission".into(),
                    items_per_blob: NZU64!(64),
                    page_cache: CacheRef::new(NZU16!(128), NZUsize!(16)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                },
            )
            .await
            .unwrap();
            let roster: Vec<_> = (0..VALIDATORS)
                .map(|i| ([i as u8; 32], PublicKey::from([i as u8; 32])))
                .collect();
            let node = Arc::new(Node::new(
                Network::new(&roster).unwrap(),
                Participant::new(0),
                NodeKeys::generate(&mut test_rng()).remove(0),
            ));
            let admission = match slots {
                Some(n) => LocalAdmission::with_slots(writer, node, log, n),
                None => LocalAdmission::new(writer, node, log),
            };
            // Pressure before screening waits for capacity instead of causing
            // a client retry. Cancelling a reservation releases its slot.
            let mut held = Vec::new();
            for _ in 0..slots.map_or(8, NonZeroU16::get) {
                held.push(admission.reserve().await.unwrap());
            }
            let mut waiting = std::pin::pin!(admission.reserve());
            assert!(futures::poll!(&mut waiting).is_pending());
            drop(held.pop());
            drop(waiting.await.unwrap());
            drop(held);
            assert!(has_metric_value(
                &context.encode(),
                "reservation_waits_total",
                1
            ));
            let send = |user, id, passes| {
                let (result, receipt) = oneshot::channel();
                let checks = vec![Check {
                    user: [user; 32].into(),
                    digest: [id; 32],
                    commitment: [id; 32],
                    passes,
                }];
                assert!(
                    admission
                        .commits
                        .try_send(Commit { checks, result })
                        .is_ok()
                );
                receipt
            };
            pending.arm();
            let gate = next_pending_sync(&pending);
            let first = send(1, 1, true);
            let bound = Duration::from_secs(10);
            tokio::time::timeout(bound, gate.blocked)
                .await
                .unwrap()
                .unwrap();
            // The writer cannot start another group while this sync is pending.
            // Cancelling one client must leave its rejection in the group.
            drop(send(1, 2, false));
            let mut later = send(1, 3, true);
            let retry = send(1, 1, false);
            let other = send(2, 4, true);
            let extra = send(3, 5, true);
            // The first sync is still blocked. The wider queue can fit more
            // than one full group, and all later grants must wait for sync.
            let overflow: Vec<_> = if slots.is_some() {
                (6..10).map(|i| send(i, i, true)).collect()
            } else {
                Vec::new()
            };
            assert!(matches!(
                later.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            gate.release.send(Ok(())).unwrap();
            for (receipt, expected) in [
                (first, true),
                (later, false),
                (retry, true),
                (other, true),
                (extra, true),
            ] {
                assert_eq!(
                    tokio::time::timeout(bound, receipt).await.unwrap().unwrap(),
                    expected
                );
            }
            for receipt in overflow {
                assert!(tokio::time::timeout(bound, receipt).await.unwrap().unwrap());
            }
            let metrics = context.encode();
            let (batches, groups) = if slots.is_some() { (10, 3) } else { (6, 2) };
            assert!(has_metric_value(
                &metrics,
                "admission_batches_total",
                batches
            ));
            assert!(has_metric_value(
                &metrics,
                "admission_duration_count",
                groups
            ));
        });
    }
}
