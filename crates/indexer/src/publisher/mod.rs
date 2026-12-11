//! Publisher components for finalized index uploads.
//!
//! The production validator path uses [`Publisher`] on the single owning
//! secondary. It persists finalized-block data before publishing an ordered
//! completeness barrier.
//!
//! | Path             | Families / tables                                            |
//! | ---------------- | ------------------------------------------------------------ |
//! | `simplex`        | certified headers, full blocks by digest, certificates       |
//! | `sql`            | `block_meta`, `tx_meta`, `tx_activity`, `account_meta`         |
//! | `qmdb` (state)   | Account-state operation log                                  |
//! | `qmdb` (tx hash) | Transaction-hash operation log                                |
//!
//! Simplex block and certificate artifacts are uploaded separately through
//! [`CertificateReporter`] using `exoware-simplex` indexes in the same Store.

pub(crate) mod block;
pub mod certificate;
pub mod qmdb;
pub mod sql;

pub use certificate::CertificateReporter;
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, Metrics,
    telemetry::metrics::{
        Counter, EncodeLabelSet, Gauge, Histogram, MetricsExt as _, Registered, raw,
    },
};
use exoware_sdk::{ClientError, ErrorCode, StoreClient, StoreWriteBatch};
pub use qmdb::Publisher;
pub use sql::SqlRow;
use std::{
    future::Future,
    time::{Duration, Instant},
};
use tracing::{Instrument as _, dispatcher, field, info_span, warn};

/// Runs CPU-bound `work` on `strategy` under the caller's tracing subscriber.
///
/// `len` sizes the job for the strategy's choice between running it inline
/// and handing it to its pool, so similar `len` at a call site must mean
/// similar cost. A panic in `work` resumes where the returned future is
/// awaited.
#[track_caller]
pub fn spawn_cpu<St, F, T>(
    strategy: &St,
    len: usize,
    work: F,
) -> impl Future<Output = T> + Send + 'static + use<St, F, T>
where
    St: Strategy,
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let subscriber = dispatcher::get_default(Clone::clone);
    strategy.spawn(len, move |_| dispatcher::with_default(&subscriber, work))
}

/// Runs one job per worker of `strategy`'s pool at once and reports whether
/// all of them ran together within two seconds, which shows that no worker is
/// held by other work.
#[cfg(test)]
pub(crate) async fn pool_workers_are_free<St: Strategy>(strategy: &St, workers: usize) -> bool {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let arrived = Arc::new(AtomicUsize::new(0));
    let deadline = Instant::now() + Duration::from_secs(2);
    let jobs: Vec<_> = (0..workers)
        .map(|_| {
            let arrived = arrived.clone();
            spawn_cpu(strategy, 1 << 20, move || {
                arrived.fetch_add(1, Ordering::SeqCst);
                while arrived.load(Ordering::SeqCst) < workers {
                    if Instant::now() > deadline {
                        return false;
                    }
                    std::thread::yield_now();
                }
                true
            })
        })
        .collect();
    futures::future::join_all(jobs)
        .await
        .into_iter()
        .all(|together| together)
}

// Resolve the subsecond differences between preparation and Store commits.
const COMMIT_DURATION_BUCKETS: [f64; 27] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.0625, 0.08, 0.1, 0.125, 0.16, 0.2, 0.25, 0.315, 0.4,
    0.5, 0.63, 0.8, 1.0, 1.25, 1.6, 2.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

// Queue recovery can leave finalized blocks waiting much longer than one commit.
const FINALIZATION_TO_PUBLICATION_BUCKETS: [f64; 32] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.0625, 0.08, 0.1, 0.125, 0.16, 0.2, 0.25, 0.315, 0.4,
    0.5, 0.63, 0.8, 1.0, 1.25, 1.6, 2.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1800.0,
    3600.0,
];

const ROW_COUNT_BUCKETS: [f64; 20] = [
    1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0, 1024.0, 4096.0, 16384.0, 65536.0,
    131072.0, 250000.0, 500000.0, 1000000.0, 2000000.0, 4000000.0,
];

const ENCODED_BYTES_BUCKETS: [f64; 18] = [
    256.0,
    1024.0,
    4096.0,
    16384.0,
    65536.0,
    262144.0,
    1048576.0,
    2097152.0,
    4194304.0,
    8388608.0,
    16777216.0,
    33554432.0,
    67108864.0,
    100663296.0,
    134217728.0,
    268435456.0,
    536870912.0,
    1073741824.0,
];

const CHUNKS_PER_BLOCK_BUCKETS: [f64; 22] = [
    1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0, 24.0,
    32.0, 64.0, 128.0, 256.0, 512.0,
];

#[derive(Clone, Copy)]
pub(crate) enum CommitKind {
    Chunk,
    Barrier,
    Simplex,
}

impl CommitKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Chunk => "chunk",
            Self::Barrier => "barrier",
            Self::Simplex => "simplex",
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct CommitLabels {
    kind: &'static str,
}

type CommitHistogram = Registered<raw::Family<CommitLabels, raw::Histogram>>;

/// Observability for store batch commits issued by the publishers.
#[derive(Clone)]
pub(crate) struct StoreCommitMetrics {
    in_flight: Gauge,
    commits: Counter,
    rows: Counter,
    retries: Counter,
    duration: CommitHistogram,
    put_attempt_duration: CommitHistogram,
    batch_rows: CommitHistogram,
    encoded_bytes: CommitHistogram,
}

impl StoreCommitMetrics {
    pub(crate) fn new(context: &impl Metrics) -> Self {
        Self {
            in_flight: context.gauge("store_commits_in_flight", "Store batch commits in flight"),
            commits: context.counter("store_commits", "Store batch commits completed"),
            rows: context.counter("store_commit_rows", "Rows committed to the store"),
            retries: context.counter(
                "store_commit_retries",
                "Store batch commit attempts that failed",
            ),
            duration: context.register(
                "store_commit_duration",
                "Store logical batch commit latency including request encoding, compression, all attempts and retry backoff, including failures (s)",
                raw::Family::<CommitLabels, raw::Histogram>::new_with_constructor(|| {
                    raw::Histogram::new(COMMIT_DURATION_BUCKETS)
                }),
            ),
            put_attempt_duration: context.register(
                "store_put_attempt_duration",
                "Store client Put attempt latency including request encoding, compression, transport and response handling, including errors and cancellation but excluding retry backoff (s)",
                raw::Family::<CommitLabels, raw::Histogram>::new_with_constructor(|| {
                    raw::Histogram::new(COMMIT_DURATION_BUCKETS)
                }),
            ),
            batch_rows: context.register(
                "store_commit_batch_rows",
                "Rows per finished logical Store commit including failures",
                raw::Family::<CommitLabels, raw::Histogram>::new_with_constructor(|| {
                    raw::Histogram::new(ROW_COUNT_BUCKETS)
                }),
            ),
            encoded_bytes: context.register(
                "store_commit_encoded_bytes",
                "Uncompressed protobuf bytes per finished logical Store commit including failures",
                raw::Family::<CommitLabels, raw::Histogram>::new_with_constructor(|| {
                    raw::Histogram::new(ENCODED_BYTES_BUCKETS)
                }),
            ),
        }
    }
}

// Observe attempts dropped mid-flight, such as on task abort or shutdown, so
// their elapsed time still reaches the histogram.
struct PutAttemptTimer {
    histogram: raw::Histogram,
    start: Instant,
}

impl Drop for PutAttemptTimer {
    fn drop(&mut self) {
        self.histogram.observe(self.start.elapsed().as_secs_f64());
    }
}

/// Metric families used by [`Publisher`].
#[derive(Clone)]
pub struct PublisherMetrics {
    /// Finalized-index data and publication commits.
    pub(crate) commit: StoreCommitMetrics,
    pub(crate) prepare_duration: Histogram,
    pub(crate) prepare_wait_duration: Histogram,
    pub(crate) prepare_cpu_duration: Histogram,
    pub(crate) chunking_duration: Histogram,
    pub(crate) chunks_per_block: Histogram,
    pub(crate) expansion_duration: Histogram,
    pub(crate) staging_duration: Histogram,
    /// One block's data path, from admission until its data is durable.
    pub(crate) persist_duration: Histogram,
    /// Wait from a block's data being durable until its barrier publishes.
    pub(crate) publication_wait_duration: Histogram,
    pub(crate) finalization_to_publication_duration: Histogram,
}

impl PublisherMetrics {
    pub fn new(context: &impl Metrics) -> Self {
        Self {
            commit: StoreCommitMetrics::new(context),
            prepare_duration: context.histogram(
                "prepare_duration",
                "Finalized block preparation execution wall time including splitting and excluding scheduling (s)",
                COMMIT_DURATION_BUCKETS,
            ),
            prepare_wait_duration: context.histogram(
                "prepare_wait_duration",
                "Publisher enqueue to start of preparation (s)",
                COMMIT_DURATION_BUCKETS,
            ),
            prepare_cpu_duration: context.histogram(
                "prepare_cpu_duration",
                "Finalized block current preparation thread CPU time excluding Rayon workers (s)",
                COMMIT_DURATION_BUCKETS,
            ),
            chunking_duration: context.histogram(
                "chunking_duration",
                "Finalized block Store batch splitting time (s)",
                COMMIT_DURATION_BUCKETS,
            ),
            chunks_per_block: context.histogram(
                "chunks_per_block",
                "Store data chunks per persisted finalized block",
                CHUNKS_PER_BLOCK_BUCKETS,
            ),
            expansion_duration: context.histogram(
                "expansion_duration",
                "Finalized block metadata and authenticated range preparation time (s)",
                COMMIT_DURATION_BUCKETS,
            ),
            staging_duration: context.histogram(
                "staging_duration",
                "Finalized block SQL preparation and Store row staging time (s)",
                COMMIT_DURATION_BUCKETS,
            ),
            persist_duration: context.histogram(
                "persist_duration",
                "Finalized block time from admission to data durable (s)",
                COMMIT_DURATION_BUCKETS,
            ),
            publication_wait_duration: context.histogram(
                "publication_wait_duration",
                "Finalized block wait from data durable to barrier published (s)",
                COMMIT_DURATION_BUCKETS,
            ),
            finalization_to_publication_duration: context.histogram(
                "finalization_to_publication_duration",
                "Finalized block time from recorded finalization to barrier published (s)",
                FINALIZATION_TO_PUBLICATION_BUCKETS,
            ),
        }
    }
}

/// Retries transient Store failures until the batch commits, backing off on
/// `clock`. Individual requests are bounded by the Store client deadline.
pub(crate) async fn commit_with_retry(
    clock: &impl Clock,
    client: &StoreClient,
    batch: &StoreWriteBatch,
    kind: CommitKind,
    metrics: &StoreCommitMetrics,
) -> Result<u64, ClientError> {
    let rows = batch.len();
    let encoded_bytes = batch.encoded_len();
    let labels = CommitLabels { kind: kind.label() };
    async {
        let start = Instant::now();
        metrics.in_flight.inc();
        let result = retry_store_commit(
            clock,
            |attempt| {
                let labels = labels.clone();
                async move {
                    let attempt_span = info_span!(
                        "store_put_attempt",
                        attempt,
                        sequence = field::Empty,
                        error = field::Empty,
                    );
                    let result = {
                        let _timer = PutAttemptTimer {
                            histogram: metrics.put_attempt_duration.get_or_create(&labels).clone(),
                            start: Instant::now(),
                        };
                        batch.commit(client).instrument(attempt_span.clone()).await
                    };
                    match &result {
                        Ok(sequence) => attempt_span.record("sequence", sequence),
                        Err(error) => attempt_span.record("error", store_error_label(error)),
                    };
                    if result.is_err() {
                        metrics.retries.inc();
                    }
                    result
                }
            },
            kind.label(),
            rows,
        )
        .await;
        metrics.in_flight.dec();

        // Count each logical batch once so retries do not distort its size distribution.
        metrics
            .duration
            .get_or_create(&labels)
            .observe(start.elapsed().as_secs_f64());
        metrics
            .batch_rows
            .get_or_create(&labels)
            .observe(rows as f64);
        metrics
            .encoded_bytes
            .get_or_create(&labels)
            .observe(encoded_bytes as f64);
        if result.is_ok() {
            metrics.commits.inc();
            metrics.rows.inc_by(rows as u64);
        }
        result
    }
    .instrument(info_span!(
        "store_commit",
        kind = kind.label(),
        rows,
        encoded_bytes
    ))
    .await
}

async fn retry_store_commit<F>(
    clock: &impl Clock,
    mut commit: impl FnMut(u32) -> F,
    what: &'static str,
    rows: usize,
) -> Result<u64, ClientError>
where
    F: Future<Output = Result<u64, ClientError>>,
{
    let mut attempt = 0u32;
    loop {
        attempt = attempt.saturating_add(1);
        match commit(attempt).await {
            Ok(seq) => return Ok(seq),
            Err(error) => {
                if !is_retryable_store_error(&error) {
                    warn!(
                        ?error,
                        put_too_large = ?error.put_too_large(),
                        attempt,
                        rows,
                        what,
                        "store batch commit failed, stopping"
                    );
                    return Err(error);
                }
                warn!(
                    ?error,
                    attempt, rows, what, "store batch commit failed, retrying"
                );
                let backoff = retry_backoff(attempt);
                clock
                    .sleep(backoff)
                    .instrument(info_span!(
                        "store_commit_backoff",
                        attempt,
                        backoff_ms = backoff.as_millis(),
                    ))
                    .await;
            }
        }
    }
}

fn store_error_label(error: &ClientError) -> &'static str {
    if error.put_too_large().is_some() {
        return "put_too_large";
    }

    match error {
        ClientError::Http(_) => "http",
        ClientError::Rpc(error) => error.code.as_str(),
        ClientError::Prefix(_) => "prefix",
        ClientError::InvalidKeyLength { .. } => "invalid_key_length",
        ClientError::WireFormat(_) => "wire_format",
    }
}

fn is_retryable_store_error(error: &ClientError) -> bool {
    if error.put_too_large().is_some() {
        return false;
    }

    match error {
        ClientError::Rpc(_) => matches!(
            error.rpc_code(),
            Some(
                ErrorCode::Aborted
                    | ErrorCode::DeadlineExceeded
                    | ErrorCode::Internal
                    | ErrorCode::ResourceExhausted
                    | ErrorCode::Unavailable
                    | ErrorCode::Unknown
            )
        ),
        ClientError::Http(_)
        | ClientError::Prefix(_)
        | ClientError::InvalidKeyLength { .. }
        | ClientError::WireFormat(_) => false,
    }
}

fn retry_backoff(attempt: u32) -> Duration {
    const INITIAL: Duration = Duration::from_millis(100);
    const MAX: Duration = Duration::from_secs(2);
    let factor = 1u32 << attempt.min(5);
    INITIAL.saturating_mul(factor).min(MAX)
}

/// Threshold signing fixtures for publisher tests.
#[cfg(test)]
pub(crate) mod fixture {
    use commonware_cryptography::{
        Signer as _,
        bls12381::{
            dkg::feldman_desmedt::deal,
            primitives::{sharing::Mode, variant::MinSig},
        },
    };
    use commonware_cryptography_curve25519::signing::{SigningKey, VerifyingKey};
    use commonware_math::algebra::Random as _;
    use commonware_utils::{N3f1, TryCollect as _, ordered::Set};
    use constantinople_engine::ThresholdScheme;
    use rand::CryptoRng;

    /// Threshold scheme that signs and verifies test finalizations.
    pub(crate) type Scheme = ThresholdScheme<VerifyingKey, MinSig>;

    /// Deals a threshold key to `n` random Ed25519 participants, returning
    /// every participant's signer and a verifier.
    pub(crate) fn threshold(
        rng: &mut impl CryptoRng,
        namespace: &[u8],
        n: u32,
    ) -> (Vec<Scheme>, Scheme) {
        // Draw distinct participants and deal each one a share of a fresh
        // group key.
        let participants: Set<_> = (0..n)
            .map(|_| SigningKey::random(&mut *rng).public_key())
            .try_collect()
            .expect("random participants must be distinct");
        let (output, shares) =
            deal::<MinSig, _, N3f1>(rng, Mode::NonZeroCounter, participants.clone())
                .expect("dealing to the participants must succeed");

        // Every signer and the verifier share the participant set and group
        // public key.
        let schemes = shares
            .into_iter()
            .map(|(_, share)| {
                Scheme::signer(
                    namespace,
                    participants.clone(),
                    output.public().clone(),
                    share,
                )
                .expect("every share must belong to a participant")
            })
            .collect();
        let verifier = Scheme::verifier(namespace, participants, output.public().clone());
        (schemes, verifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic, telemetry::metrics::has_metric_value};
    use exoware_sdk::{ConnectError, Key};
    use tokio::time::timeout;

    fn put_error_response(error: ConnectError) -> axum::response::Response {
        use axum::{http::header::CONTENT_TYPE, response::IntoResponse as _};

        (
            error.http_status(),
            [(CONTENT_TYPE, "application/json")],
            error.to_json(),
        )
            .into_response()
    }

    #[test]
    fn store_commit_replays_compressed_put_as_one_sequence() {
        use axum::{
            Router,
            body::{Body, to_bytes},
            extract::Request,
            http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE},
            middleware::{Next, from_fn},
        };
        use exoware_simulator::{AppState, Log as _, RocksStore, Sequence as _, connect_stack};
        use std::sync::{Arc, Mutex};

        const VALUE_LEN: usize = 64 * 1024;

        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let metrics = StoreCommitMetrics::new(&context);
            for failures in [0, 1] {
                let engine =
                    Arc::new(RocksStore::open_owned(tempfile::tempdir().unwrap(), None).unwrap());
                let requests = Arc::new(Mutex::new(Vec::new()));
                let observed = requests.clone();
                let observed_engine = engine.clone();
                let app = Router::new()
                    .fallback_service(connect_stack(AppState::new(engine.clone())))
                    .layer(from_fn(move |request: Request, next: Next| {
                        let requests = observed.clone();
                        let engine = observed_engine.clone();
                        async move {
                            assert_eq!(request.uri().path(), "/log.ingest.v1.Service/Put");
                            assert_eq!(request.headers()[CONTENT_TYPE], "application/proto");
                            assert_eq!(request.headers()[AUTHORIZATION], "Bearer write-key");
                            assert_eq!(request.headers()[CONTENT_ENCODING], "zstd");
                            assert!(!request.headers().contains_key("connect-content-encoding"));

                            let (parts, body) = request.into_parts();
                            let body = to_bytes(body, 8 * 1024 * 1024).await.unwrap();
                            let attempt = {
                                let mut requests = requests.lock().unwrap();
                                requests.push(body.clone());
                                requests.len()
                            };
                            if attempt <= failures {
                                assert_eq!(engine.current_sequence(), 0);
                                return put_error_response(ConnectError::unavailable("retry"));
                            }
                            next.run(Request::from_parts(parts, Body::from(body))).await
                        }
                    }));
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
                let client =
                    crate::store::writer_store_client_on(&context, &url, Some("write-key"))
                        .unwrap();
                let target = client.unprefixed();
                let mut batch = StoreWriteBatch::new();

                // Repetitive values exceed the client's compression threshold and compress well.
                for marker in 1..=3 {
                    batch
                        .push(
                            &target,
                            &Key::from(vec![marker; 8]),
                            vec![marker; VALUE_LEN],
                        )
                        .unwrap();
                }
                let sequence =
                    commit_with_retry(&context, &client, &batch, CommitKind::Chunk, &metrics)
                        .await
                        .unwrap();
                assert_eq!(sequence, 1);
                assert_eq!(engine.current_sequence(), 1);
                let logged = engine
                    .get_batch(sequence)
                    .await
                    .unwrap()
                    .unwrap()
                    .decode_response()
                    .unwrap();
                let entries = logged
                    .entries
                    .into_iter()
                    .map(|row| (row.key, row.value))
                    .collect::<Vec<_>>();
                assert_eq!(entries, batch.entries());
                assert!(engine.get_batch(sequence + 1).await.unwrap().is_none());

                // Every attempt resends one identical zstd-compressed PutRequest.
                let requests = requests.lock().unwrap();
                assert_eq!(requests.len(), failures + 1);
                for request in requests.iter() {
                    assert_eq!(request, &requests[0]);
                    assert!(request.starts_with(b"\x28\xb5\x2f\xfd"));
                    assert!(request.len() < batch.encoded_len());
                }
                server.abort();
            }
        });
    }

    fn metric_sample(encoded: &str, name: &str, kind: CommitKind) -> f64 {
        let sample = format!("{name}{{kind=\"{}\"}} ", kind.label());
        encoded
            .lines()
            .find_map(|line| line.strip_prefix(&sample))
            .unwrap_or_else(|| panic!("missing sample {sample} in {encoded}"))
            .parse()
            .expect("numeric metric sample")
    }

    fn commit_batch(client: &StoreClient) -> StoreWriteBatch {
        let client = crate::namespaces::state_qmdb_client(client).expect("namespace builds");
        let mut batch = StoreWriteBatch::new();
        batch
            .push(&client, &Key::from(vec![1; 8]), vec![7; 200])
            .unwrap();
        batch
            .push(&client, &Key::from(vec![2; 8]), vec![9; 5])
            .unwrap();
        batch
    }

    fn assert_commit_samples(encoded: &str, kind: CommitKind, rows: usize, encoded_bytes: usize) {
        for name in [
            "store_commit_duration_count",
            "store_commit_batch_rows_count",
            "store_commit_encoded_bytes_count",
        ] {
            assert_eq!(metric_sample(encoded, name, kind), 1.0);
        }
        assert_eq!(
            metric_sample(encoded, "store_commit_batch_rows_sum", kind),
            rows as f64,
        );
        assert_eq!(
            metric_sample(encoded, "store_commit_encoded_bytes_sum", kind),
            encoded_bytes as f64,
        );
    }

    #[test]
    fn store_commit_metrics_distinguish_kinds_and_exact_encoded_bytes() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let (server, url) = exoware_simulator::open_temp().await.expect("spawn Store");
            let client = crate::store::writer_store_client(&url, None).expect("client builds");
            let metrics = StoreCommitMetrics::new(&context);
            let batch = commit_batch(&client);

            // The larger value needs two-byte lengths for both its field and entry envelope.
            let expected_bytes =
                batch.entries()[0].0.len() + 200 + 8 + batch.entries()[1].0.len() + 5 + 6;
            assert_eq!(batch.encoded_len(), expected_bytes);
            for kind in [CommitKind::Chunk, CommitKind::Barrier, CommitKind::Simplex] {
                commit_with_retry(&context, &client, &batch, kind, &metrics)
                    .await
                    .expect("commit succeeds");
                assert_commit_samples(&context.encode(), kind, 2, expected_bytes);
                assert_eq!(
                    metric_sample(&context.encode(), "store_put_attempt_duration_count", kind),
                    1.0,
                );
            }

            let encoded = context.encode();
            assert!(has_metric_value(&encoded, "store_commits_total", 3));
            assert!(has_metric_value(&encoded, "store_commit_rows_total", 6));
            assert!(has_metric_value(&encoded, "store_commit_retries_total", 0));
            assert!(has_metric_value(&encoded, "store_commits_in_flight", 0));
            server.abort();
        });
    }

    #[test]
    fn store_commit_metrics_record_failed_logical_batch_once_after_retry() {
        use axum::Router;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let attempts = Arc::new(AtomicUsize::new(0));
            let observed_attempts = attempts.clone();
            let app = Router::new().fallback(move || {
                let attempts = observed_attempts.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        put_error_response(ConnectError::unavailable("retry"))
                    } else {
                        put_error_response(ConnectError::invalid_argument("reject"))
                    }
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = crate::store::store_client(&url, None).expect("client builds");
            let metrics = StoreCommitMetrics::new(&context);
            let batch = commit_batch(&client);
            let error = commit_with_retry(&context, &client, &batch, CommitKind::Chunk, &metrics)
                .await
                .expect_err("Store rejects commit");

            assert_eq!(error.rpc_code(), Some(ErrorCode::InvalidArgument));
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
            let encoded = context.encode();
            assert_commit_samples(
                &encoded,
                CommitKind::Chunk,
                batch.len(),
                batch.encoded_len(),
            );
            let logical_duration =
                metric_sample(&encoded, "store_commit_duration_sum", CommitKind::Chunk);
            let attempt_duration = metric_sample(
                &encoded,
                "store_put_attempt_duration_sum",
                CommitKind::Chunk,
            );
            assert_eq!(
                metric_sample(
                    &encoded,
                    "store_put_attempt_duration_count",
                    CommitKind::Chunk
                ),
                2.0,
            );
            assert!(attempt_duration >= 0.02);
            assert!(logical_duration - attempt_duration >= 0.2);
            assert!(has_metric_value(&encoded, "store_commits_total", 0));
            assert!(has_metric_value(&encoded, "store_commit_rows_total", 0));
            assert!(has_metric_value(&encoded, "store_commit_retries_total", 2));
            assert!(has_metric_value(&encoded, "store_commits_in_flight", 0));
            server.abort();
        });
    }

    #[test]
    fn store_put_attempt_metrics_record_cancellation() {
        use axum::{Router, http::StatusCode};

        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let app = Router::new().fallback(std::future::pending::<StatusCode>);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = crate::store::store_client(&url, None).expect("client builds");
            let metrics = StoreCommitMetrics::new(&context);
            let batch = commit_batch(&client);

            timeout(
                Duration::from_millis(25),
                commit_with_retry(&context, &client, &batch, CommitKind::Chunk, &metrics),
            )
            .await
            .expect_err("stalled commit is cancelled");

            let encoded = context.encode();
            assert_eq!(
                metric_sample(
                    &encoded,
                    "store_put_attempt_duration_count",
                    CommitKind::Chunk
                ),
                1.0,
            );
            assert!(
                metric_sample(
                    &encoded,
                    "store_put_attempt_duration_sum",
                    CommitKind::Chunk
                ) >= 0.025
            );
            server.abort();
        });
    }

    #[test]
    fn store_retry_recovers_from_transient_failure() {
        deterministic::Runner::default().start(|context| async move {
            let start = context.current();
            let mut attempts = 0;
            let sequence = retry_store_commit(
                &context,
                |_| {
                    attempts += 1;
                    std::future::ready(if attempts == 1 {
                        Err(ClientError::Rpc(Box::new(ConnectError::unavailable(
                            "busy",
                        ))))
                    } else {
                        Ok(17)
                    })
                },
                "test",
                1,
            )
            .await
            .expect("transient failure should recover");

            assert_eq!(attempts, 2);
            assert_eq!(sequence, 17);
            assert_eq!(
                context.current().duration_since(start).unwrap(),
                Duration::from_millis(200)
            );
        });
    }

    #[test]
    fn store_retry_stops_on_nonretryable_error() {
        deterministic::Runner::default().start(|context| async move {
            let start = context.current();
            let mut attempts = 0;
            let error = retry_store_commit(
                &context,
                |_| {
                    attempts += 1;
                    std::future::ready(Err(ClientError::WireFormat("reject".to_string())))
                },
                "test",
                1,
            )
            .await
            .expect_err("deterministic failure must stop");

            assert_eq!(attempts, 1);
            assert_eq!(
                context.current().duration_since(start).unwrap(),
                Duration::ZERO
            );
            assert!(matches!(error, ClientError::WireFormat(message) if message == "reject"));
        });
    }

    #[test]
    fn store_retry_recovers_after_repeated_overload() {
        deterministic::Runner::default().start(|context| async move {
            let start = context.current();
            let mut attempts = 0;
            let sequence = retry_store_commit(
                &context,
                |attempt| {
                    attempts = attempt;
                    std::future::ready(if attempt <= 8 {
                        Err(ClientError::Rpc(Box::new(
                            ConnectError::resource_exhausted("busy"),
                        )))
                    } else {
                        Ok(17)
                    })
                },
                "test",
                1,
            )
            .await
            .expect("overload should recover without restarting");

            assert_eq!(attempts, 9);
            assert_eq!(sequence, 17);
            assert_eq!(
                context.current().duration_since(start).unwrap(),
                Duration::from_secs(11)
            );
        });
    }

    #[test]
    fn store_retry_recovers_after_repeated_request_timeouts() {
        deterministic::Runner::default().start(|context| async move {
            let start = context.current();
            let clock = &context;
            let sequence = retry_store_commit(
                &context,
                |attempt| async move {
                    if attempt <= 3 {
                        clock.sleep(Duration::from_secs(30)).await;
                        Err(ClientError::Rpc(Box::new(ConnectError::deadline_exceeded(
                            "request timed out",
                        ))))
                    } else {
                        Ok(17)
                    }
                },
                "test",
                1,
            )
            .await
            .expect("request timeouts should not impose an overall deadline");

            assert_eq!(sequence, 17);
            assert_eq!(
                context.current().duration_since(start).unwrap(),
                Duration::from_millis(91_400)
            );
        });
    }

    #[test]
    fn store_retry_preserves_put_too_large_without_retrying() {
        deterministic::Runner::default().start(|context| async move {
            use exoware_sdk::{
                google::rpc::ErrorInfo,
                limits::{INGEST_ERROR_DOMAIN, PUT_TOO_LARGE_REASON},
                with_error_info_detail,
            };

            let info = ErrorInfo {
                domain: INGEST_ERROR_DOMAIN.to_string(),
                reason: PUT_TOO_LARGE_REASON.to_string(),
                metadata: [("entries", "2000001"), ("max_entries", "2000000")]
                    .into_iter()
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .collect(),
                ..Default::default()
            };
            let start = context.current();
            let mut attempts = 0;
            let error = retry_store_commit(
                &context,
                |_| {
                    attempts += 1;
                    std::future::ready(Err(ClientError::Rpc(Box::new(with_error_info_detail(
                        ConnectError::invalid_argument("too large"),
                        info.clone(),
                    )))))
                },
                "test",
                1,
            )
            .await
            .expect_err("oversized batch must fail immediately");

            assert_eq!(attempts, 1);
            assert_eq!(
                context.current().duration_since(start).unwrap(),
                Duration::ZERO
            );
            assert!(error.put_too_large().is_some());
        });
    }
}
