//! Serialize admission decisions independently of HTTP request lifetimes.

use axum::http::StatusCode;
use commonware_codec::Encode;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_runtime::telemetry::metrics::{MetricsExt as _, histogram::Buckets};
use commonware_storage::Context;
use constantinople_auth::{
    PublicKey, Submission,
    local::{
        Node,
        store::{AdmissionLog, Check},
    },
};
use constantinople_primitives::SignedTransaction;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

/// Leave room for the five concurrent ingress jobs and for arrivals during a sync.
const PENDING_BATCHES: usize = 8;

/// A primary's private setup and the sole writer of its admission log.
pub struct LocalAdmission {
    pub(super) node: Arc<Node>,
    commits: mpsc::Sender<Commit>,
}

/// A local upload whose channel MAC and designated proposer were verified.
pub(super) struct Authenticated<'a, H: Hasher> {
    pub submission: &'a Submission<SignedTransaction<H>>,
    pub user: PublicKey,
    pub digest: [u8; 32],
}

struct Commit {
    checks: Vec<Check>,
    result: oneshot::Sender<bool>,
}

impl LocalAdmission {
    /// Start the writer on the HTTP server's Tokio runtime. Use a recovered log
    /// for this node and generation. A storage failure disables local admission
    /// until recovery, including for previously accepted requests.
    pub fn new<E: Context>(context: E, node: Arc<Node>, mut log: AdmissionLog<E>) -> Self {
        let (commits, mut requests) = mpsc::channel::<Commit>(PENDING_BATCHES);
        let duration = context.histogram(
            "admission_duration",
            "Seconds to commit a group of local MAC admission batches",
            Buckets::NETWORK,
        );
        let batches = context.counter("admission_batches", "Local MAC batches durably decided");
        let _writer = tokio::spawn(async move {
            let mut group = Vec::with_capacity(PENDING_BATCHES);
            while requests.recv_many(&mut group, PENDING_BATCHES).await != 0 {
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
                        tracing::error!(context = %context.name().label, %error, "admission log failed");
                        break;
                    }
                }
            }
        });
        Self { node, commits }
    }

    /// All envelopes in the batch have already been authenticated. Reserve
    /// space before screening so even a disconnected client cannot interrupt
    /// the handoff to the log. Only the durable batch verdict is observable.
    pub(super) fn screen<H: Hasher>(
        &self,
        rows: Vec<Authenticated<'_, H>>,
        strategy: &impl Strategy,
    ) -> Result<oneshot::Receiver<bool>, StatusCode> {
        let slot = self
            .commits
            .try_reserve()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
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
        slot.send(Commit { checks, result });
        Ok(receipt)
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
        runtime::Runner::default().start(|context| async move {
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
            let admission = LocalAdmission::new(writer, node, log);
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
            let metrics = context.encode();
            assert!(has_metric_value(&metrics, "admission_batches_total", 6));
            assert!(has_metric_value(&metrics, "admission_duration_count", 2));
        });
    }
}
