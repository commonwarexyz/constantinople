//! Isolates finalized indexing so validator startup can wire it as one subsystem.

mod budget;
mod consumer;
mod payloads;
mod producer;
mod queue;
mod traces;

use crate::{config::IndexerConfig, run::CriticalTask};
use budget::{FINALIZED_UPLOAD_AMPLIFICATION, FINALIZED_UPLOAD_BUDGET_QUANTUM_BYTES, UploadBudget};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, sha256::Sha256};
use commonware_cryptography_curve25519::signing::VerifyingKey;
use commonware_parallel::Rayon;
use commonware_runtime::{
    Clock as _, Handle, Spawner as _, Strategizer as _, Supervisor as _,
    iouring::Context as RuntimeContext,
};
use constantinople_application::consensus::FinalizedHookFn;
use constantinople_engine::{
    ThresholdScheme,
    types::{EngineBlock, EngineCommitment, FinalizationReader},
};
use constantinople_indexer::{
    CertificateReporter, Publisher, StoreClientBuildError,
    namespaces::{
        PUBLICATION_TARGET_PREFIX_VALUE, SIMPLEX_PREFIX_VALUE, SQL_META_PREFIX_VALUE,
        STATE_QMDB_PREFIX_VALUE, TRANSACTIONS_QMDB_PREFIX_VALUE,
    },
    publisher::{
        PublisherMetrics,
        qmdb::{CapturedFinalizedUpload, PublishError, QueuedFinalizedUpload},
    },
};
use consumer::{FinalizedUploadConsumer, FinalizedUploadMetrics};
use payloads::PayloadStore;
use producer::{FinalizedCaptureMetrics, FinalizedUploadProducer};
use queue::{
    FinalizedQueueWriter, FinalizedReceiptStore, init_finalized_queue, recover_capture_receipt,
    scan_finalized_queue_records, sweep_finalized_payloads,
};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Mutex;
use traces::{CaptureTraces, block_span};
use tracing::{Instrument as _, error, info, info_span, warn};

const MAX_FINALIZED_QUEUE_UPLOADS: usize = 64;

const DURATION_BUCKETS: [f64; 27] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.0625, 0.08, 0.1, 0.125, 0.16, 0.2, 0.25, 0.315, 0.4,
    0.5, 0.63, 0.8, 1.0, 1.25, 1.6, 2.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

type EngineCertReporter =
    CertificateReporter<Sha256, VerifyingKey, ThresholdScheme<VerifyingKey, MinSig>>;
type EnginePublisher = Publisher<Sha256, VerifyingKey>;
type EngineQueuedUpload = QueuedFinalizedUpload<Sha256, VerifyingKey, MinSig>;
type EngineCapturedUpload = CapturedFinalizedUpload<Sha256, VerifyingKey, MinSig>;
type FinalizedPayloads = PayloadStore<RuntimeContext>;
type EngineFinalizationReader = FinalizationReader<Sha256, VerifyingKey, MinSig>;
type ValidatorFinalizedHook =
    FinalizedHookFn<EngineCommitment<Sha256, VerifyingKey>, Sha256, VerifyingKey>;

/// Saturating conversion for gauge increments and decrements.
fn metric_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Runs CPU work on the sidecar's blocking pool, resuming its panic.
async fn run_blocking<T>(
    sidecar: &tokio::runtime::Handle,
    work: impl FnOnce() -> T + Send + 'static,
) -> T
where
    T: Send + 'static,
{
    match sidecar.spawn_blocking(work).await {
        Ok(value) => value,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(error) => panic!("sidecar blocking task failed. {error}"),
    }
}

/// Bundle of indexer state that needs to outlive engine startup.
pub(crate) struct IndexerHandle {
    pub(crate) finalized_hook: ValidatorFinalizedHook,
    pub(crate) finalizations: Arc<OnceLock<EngineFinalizationReader>>,
    pub(crate) critical_task: CriticalTask,
    captured_height: u64,
}

impl IndexerHandle {
    pub(crate) fn validate_startup(&self, processed_height: u64) {
        validate_capture_progress(self.captured_height, processed_height);
    }
}

fn validate_capture_progress(captured_height: u64, processed_height: u64) {
    // Capture commits before Marshal records the acknowledgement, so a receipt
    // ahead of processed progress is valid after a crash.
    assert!(
        captured_height >= processed_height,
        "cannot start indexer with capture height {captured_height} behind the node's processed height {processed_height}. Indexing requires continuous capture from genesis. Restore matching node and indexer data or use a fresh indexing node and Store"
    );
}

/// Connects the indexer publisher once and shares it across uploads.
struct LazyPublisher {
    context: RuntimeContext,
    /// Runs the connection, the publisher's worker and its Store requests.
    sidecar: tokio::runtime::Handle,
    store_url: String,
    api_key: Option<String>,
    buffer: usize,
    metrics: PublisherMetrics,
    strategy: Rayon,
    require_fresh: bool,
    publisher: Mutex<Option<Arc<EnginePublisher>>>,
}

impl LazyPublisher {
    fn new(
        context: RuntimeContext,
        sidecar: tokio::runtime::Handle,
        store_url: String,
        api_key: Option<String>,
        buffer: usize,
        strategy: Rayon,
        require_fresh: bool,
    ) -> Self {
        // Connection retries must reuse the registered metrics.
        let metrics = PublisherMetrics::new(&context);
        Self {
            context,
            sidecar,
            store_url,
            api_key,
            buffer,
            metrics,
            strategy,
            require_fresh,
            publisher: Mutex::new(None),
        }
    }

    /// Connect on first use. The slot lock is held across the connect so
    /// concurrent callers share one publisher instead of racing to create two.
    async fn publisher(&self) -> Arc<EnginePublisher> {
        let mut slot = self.publisher.lock().await;
        if let Some(publisher) = slot.as_ref() {
            return publisher.clone();
        }
        loop {
            let store_url = self.store_url.clone();
            let api_key = self.api_key.clone();
            let buffer = self.buffer;
            let metrics = self.metrics.clone();
            let strategy = self.strategy.clone();
            let require_fresh = self.require_fresh;
            let connect = self.sidecar.spawn(
                async move {
                    EnginePublisher::connect(
                        &store_url,
                        api_key.as_deref(),
                        buffer,
                        metrics,
                        strategy,
                        require_fresh,
                    )
                    .await
                }
                .in_current_span(),
            );
            let connect = connect.await.unwrap_or_else(|error| {
                panic!("indexer publisher connection task failed. {error}")
            });
            match connect {
                Ok((publisher, worker)) => {
                    // The sidecar keeps a panicking task to itself. Resuming the
                    // worker's panic here fails the validator as a runtime task would.
                    self.context
                        .child("publisher_worker")
                        .spawn(move |_| async move {
                            if let Err(error) = worker.await
                                && error.is_panic()
                            {
                                std::panic::resume_unwind(error.into_panic());
                            }
                        });
                    let publisher = Arc::new(publisher);
                    *slot = Some(publisher.clone());
                    return publisher;
                }
                Err(error @ PublishError::NonFreshNamespace { .. }) => {
                    panic!("fresh namespace validation failed. {error}")
                }
                Err(error) => {
                    warn!(
                        error = %error,
                        "indexer publisher connection failed, retrying",
                    );
                    self.context.sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
}

// A panic in the finalized index uploader already fails the runtime. The
// Simplex uploader runs on the sidecar, which keeps its panic, so this fails the
// runtime when either task panics, returns or is aborted, any of which would
// otherwise stop indexing without a restart.
pub(crate) fn indexer_critical_task(
    cert_join: tokio::task::JoinHandle<()>,
    finalized_join: Handle<()>,
) -> CriticalTask {
    Box::pin(async move {
        let (task, result) = tokio::select! {
            result = cert_join => (
                "Simplex certificate uploader",
                result.map_err(|error| error.to_string()),
            ),
            result = finalized_join => (
                "finalized index uploader",
                result.map_err(|error| error.to_string()),
            ),
        };
        match result {
            Ok(()) => error!(task, "critical indexer task exited"),
            Err(error) => error!(task, %error, "critical indexer task failed"),
        }
    })
}

/// Build the indexer wiring iff the secondary validator opted in.
///
/// Store clients and their workers run on `sidecar`. Queue storage and
/// upload scheduling run on `context`.
pub(crate) async fn maybe_build_indexer(
    context: RuntimeContext,
    sidecar: tokio::runtime::Handle,
    is_primary: bool,
    indexer: Option<IndexerConfig>,
    partition_prefix: &str,
) -> Result<Option<IndexerHandle>, StoreClientBuildError> {
    let Some(cfg) = indexer else {
        return Ok(None);
    };
    if is_primary {
        return Ok(None);
    }

    let max_active_uploads = cfg
        .upload_max_in_flight
        .clamp(1, MAX_FINALIZED_QUEUE_UPLOADS);
    info!(
        store_url = %cfg.store_url,
        upload_budget_bytes = cfg.upload_budget_bytes,
        upload_max_in_flight = max_active_uploads,
        configured_upload_max_in_flight = cfg.upload_max_in_flight,
        publisher_rayon_threads = cfg.publisher_rayon_threads.get(),
        upload_amplification = FINALIZED_UPLOAD_AMPLIFICATION,
        upload_budget_quantum_bytes = FINALIZED_UPLOAD_BUDGET_QUANTUM_BYTES,
        "starting full indexer uploaders",
    );
    info!(
        state_qmdb_prefix = %format_args!("0x{STATE_QMDB_PREFIX_VALUE:02x}"),
        transactions_qmdb_prefix = %format_args!("0x{TRANSACTIONS_QMDB_PREFIX_VALUE:02x}"),
        simplex_prefix = %format_args!("0x{SIMPLEX_PREFIX_VALUE:02x}"),
        sql_meta_prefix = %format_args!("0x{SQL_META_PREFIX_VALUE:02x}"),
        publication_target_prefix = %format_args!("0x{PUBLICATION_TARGET_PREFIX_VALUE:02x}"),
        "indexer Store layout",
    );
    let budget = UploadBudget::new(
        &context.child("finalized_upload_budget"),
        cfg.upload_budget_bytes,
    );
    let upload_metrics = FinalizedUploadMetrics::new(&context.child("finalized_upload"));
    let capture_metrics = FinalizedCaptureMetrics::new(&context.child("finalized_capture"));
    let (cert_reporter, cert_join) = EngineCertReporter::connect(
        &context.child("simplex_upload"),
        &sidecar,
        &cfg.store_url,
        cfg.api_key.as_deref(),
        max_active_uploads,
    )?;
    let (queue, mut queue_reader) =
        init_finalized_queue(context.child("finalized_queue"), partition_prefix).await;
    let queue_writer = FinalizedQueueWriter::new(queue);
    let payloads = PayloadStore::new(
        context.child("finalized_payloads"),
        format!("{partition_prefix}-finalized-index-payloads"),
    );
    let (receipt_store, stored_receipt) =
        FinalizedReceiptStore::open(context.child("finalized_capture_receipt"), partition_prefix)
            .await;
    let records = scan_finalized_queue_records(&mut queue_reader).await;
    let payload_floor = queue_reader.ack_floor();
    sweep_finalized_payloads(&payloads, &records).await;
    let queue_tail = records.last().map(|(_, record)| record.receipt);
    let receipt = recover_capture_receipt(stored_receipt, queue_tail);

    // Records exist only after a capture, and a captured block may already be
    // uploaded, so the remote namespaces are validated as fresh only when
    // nothing was ever captured. That validation completes before the engine
    // can deliver a block to capture.
    let require_fresh = receipt.is_none();
    let strategy = context.strategy(cfg.publisher_rayon_threads);
    let publisher = Arc::new(LazyPublisher::new(
        context.child("publisher"),
        sidecar.clone(),
        cfg.store_url,
        cfg.api_key,
        max_active_uploads,
        strategy,
        require_fresh,
    ));
    if require_fresh {
        publisher
            .publisher()
            .instrument(info_span!("indexer.publisher.connect"))
            .await;
    }

    let consumer_context = context.child("finalized_upload_consumer");
    let finalizations = Arc::new(OnceLock::new());
    let traces = CaptureTraces::default();
    let finalized_producer = FinalizedUploadProducer {
        sidecar: sidecar.clone(),
        writer: queue_writer.clone(),
        payloads: payloads.clone(),
        receipt: Arc::new(Mutex::new(receipt)),
        capture_metrics,
        finalizations: finalizations.clone(),
        traces: traces.clone(),
    };
    let consumer = FinalizedUploadConsumer {
        sidecar,
        publisher,
        cert_reporter,
        writer: queue_writer,
        reader: queue_reader,
        payloads,
        receipt_store,
        max_active: max_active_uploads,
        budget,
        metrics: upload_metrics,
        payload_floor,
        traces,
        replay_through: queue_tail.map_or(0, |receipt| receipt.height),
    };
    let finalized_join = consumer_context.spawn(move |context| consumer.run(context));
    Ok(Some(IndexerHandle {
        finalized_hook: indexer_finalized_hook(finalized_producer),
        finalizations,
        critical_task: indexer_critical_task(cert_join, finalized_join),
        captured_height: receipt.map_or(0, |receipt| receipt.height),
    }))
}

fn indexer_finalized_hook(finalized_producer: FinalizedUploadProducer) -> ValidatorFinalizedHook {
    Arc::new(move |block, artifacts| {
        let height = block.header.height;
        let trace = block_span(height, "finalization");
        trace.record("block_digest", tracing::field::display(block.seal()));
        let capture = info_span!(parent: &trace, "indexer.capture", height);
        let block = EngineBlock::from(block);
        let finalized_producer = finalized_producer.clone();
        Box::pin(
            async move { finalized_producer.enqueue(block, artifacts, trace).await }
                .instrument(capture),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{
        FINALIZED_UPLOAD_BUDGET_QUANTUM_BYTES, IndexerConfig, StoreClientBuildError,
        maybe_build_indexer,
        queue::{FinalizedReceiptStore, capture_receipt},
        validate_capture_progress,
    };
    use commonware_runtime::{Clock as _, Runner as _, Supervisor as _};
    use commonware_utils::NZUsize;
    use std::time::Duration;

    /// A tokio runtime for the indexer's Store clients.
    fn sidecar() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("sidecar runtime builds")
    }

    #[test]
    fn startup_allows_fresh_capture_and_acknowledgement_replay() {
        validate_capture_progress(0, 0);
        validate_capture_progress(7, 7);
        validate_capture_progress(8, 7);
    }

    #[test]
    #[should_panic(
        expected = "cannot start indexer with capture height 0 behind the node's processed height 7"
    )]
    fn startup_rejects_enabling_capture_after_processing_history() {
        validate_capture_progress(0, 7);
    }

    #[test]
    #[should_panic(
        expected = "cannot start indexer with capture height 6 behind the node's processed height 7"
    )]
    fn startup_rejects_capture_history_behind_processed_progress() {
        validate_capture_progress(6, 7);
    }

    #[test]
    fn only_fresh_startup_waits_for_the_publisher_connection() {
        let sidecar = sidecar();
        commonware_runtime::iouring::Runner::default().start(|context| async move {
            let indexer = IndexerConfig {
                store_url: "http://127.0.0.1:1".to_string(),
                api_key: None,
                publisher_rayon_threads: NZUsize!(2),
                upload_max_in_flight: 1,
                upload_budget_bytes: FINALIZED_UPLOAD_BUDGET_QUANTUM_BYTES,
            };

            // Remote namespaces must be validated as fresh before the first capture.
            let fresh = context
                .timeout(
                    Duration::from_millis(500),
                    Box::pin(maybe_build_indexer(
                        context.child("fresh"),
                        sidecar.handle().clone(),
                        false,
                        Some(indexer.clone()),
                        "fresh",
                    )),
                )
                .await;
            assert!(fresh.is_err(), "fresh startup must wait for validation");

            // A durable capture receipt means validation already happened.
            let (store, _) = FinalizedReceiptStore::open(context.child("seed"), "restart").await;
            store.persist(capture_receipt(1, 2, 2)).await;
            drop(store);
            context
                .timeout(
                    Duration::from_secs(2),
                    Box::pin(maybe_build_indexer(
                        context.child("restart"),
                        sidecar.handle().clone(),
                        false,
                        Some(indexer),
                        "restart",
                    )),
                )
                .await
                .expect("publisher connection should not block restart")
                .expect("indexer Store client should build")
                .expect("secondary should keep indexer wiring");
        });
    }

    #[test]
    fn invalid_indexer_url_fails_secondary_startup() {
        let sidecar = sidecar();
        commonware_runtime::iouring::Runner::default().start(|context| async move {
            let indexer = IndexerConfig {
                store_url: "http://invalid host".to_string(),
                api_key: None,
                publisher_rayon_threads: NZUsize!(2),
                upload_max_in_flight: 1,
                upload_budget_bytes: FINALIZED_UPLOAD_BUDGET_QUANTUM_BYTES,
            };
            let error = context
                .timeout(
                    Duration::from_secs(2),
                    Box::pin(maybe_build_indexer(
                        context.child("indexer"),
                        sidecar.handle().clone(),
                        false,
                        Some(indexer),
                        "test",
                    )),
                )
                .await
                .expect("invalid URL must not enter the connection retry loop")
                .err()
                .expect("invalid URL should fail startup");

            assert!(matches!(error, StoreClientBuildError::InvalidUrl { .. }));
        });
    }

    #[test]
    fn invalid_indexer_api_key_fails_secondary_startup() {
        let sidecar = sidecar();
        commonware_runtime::iouring::Runner::default().start(|context| async move {
            let indexer = IndexerConfig {
                store_url: "http://127.0.0.1:1".to_string(),
                api_key: Some("invalid\nkey".to_string()),
                publisher_rayon_threads: NZUsize!(2),
                upload_max_in_flight: 1,
                upload_budget_bytes: FINALIZED_UPLOAD_BUDGET_QUANTUM_BYTES,
            };
            let error = context
                .timeout(
                    Duration::from_secs(2),
                    Box::pin(maybe_build_indexer(
                        context.child("indexer"),
                        sidecar.handle().clone(),
                        false,
                        Some(indexer),
                        "test",
                    )),
                )
                .await
                .expect("invalid API key must not enter the connection retry loop")
                .err()
                .expect("invalid API key should fail startup");

            assert!(matches!(error, StoreClientBuildError::InvalidApiKey));
        });
    }
}
