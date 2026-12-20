//! Async submission engine.
//!
//! Each stream submits one batch at a time. Transient failures retry the same signed bytes.

use crate::signer::Tx;
use commonware_codec::Encode;
use commonware_runtime::{
    Metrics as RuntimeMetrics,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use commonware_utils::sys_rng;
use constantinople_mempool::webserver::{SubmitError, TxStatus};
use rand::RngExt as _;
use std::{fmt, sync::Arc, time::Duration};
use tokio::time::Instant;
use tracing::{debug, info, warn};

struct Metrics {
    submitted_batches: Counter,
    submitted_transactions: Counter,
    finalized_transactions: Counter,
    filtered_transactions: Counter,
    dropped_transactions: Counter,
    submit_errors: Counter,
    unavailable_responses: Counter,
}

impl Metrics {
    fn init(context: &impl RuntimeMetrics) -> Self {
        Self {
            submitted_batches: context
                .counter("submitted_batches", "Submitted transaction batches"),
            submitted_transactions: context
                .counter("submitted_transactions", "Submitted transactions"),
            finalized_transactions: context
                .counter("finalized_transactions", "Finalized transactions"),
            filtered_transactions: context
                .counter("filtered_transactions", "Filtered transactions"),
            dropped_transactions: context.counter("dropped_transactions", "Dropped transactions"),
            submit_errors: context.counter("submit_errors", "Relayer submit errors"),
            unavailable_responses: context.counter(
                "unavailable_responses",
                "Relayer 503 responses, each retried with the same batch",
            ),
        }
    }
}

/// Prometheus counters shared across submitters, exported via the metrics endpoint and read back
/// by [`Stats::totals`] for the periodic progress log.
pub struct Stats {
    metrics: Metrics,
}

#[derive(Clone, Copy)]
pub struct Totals {
    pub finalized: u64,
    pub filtered: u64,
    pub dropped: u64,
    pub errors: u64,
    pub unavailable: u64,
}

impl Stats {
    pub fn new(context: impl RuntimeMetrics) -> Self {
        Self {
            metrics: Metrics::init(&context),
        }
    }

    pub fn totals(&self) -> Totals {
        Totals {
            finalized: self.metrics.finalized_transactions.get(),
            filtered: self.metrics.filtered_transactions.get(),
            dropped: self.metrics.dropped_transactions.get(),
            errors: self.metrics.submit_errors.get(),
            unavailable: self.metrics.unavailable_responses.get(),
        }
    }

    fn record_submitted(&self, count: u64) {
        self.metrics.submitted_batches.inc();
        self.metrics.submitted_transactions.inc_by(count);
    }

    fn record_finalized(&self, count: u64) {
        self.metrics.finalized_transactions.inc_by(count);
    }

    fn record_filtered(&self, count: u64) {
        self.metrics.filtered_transactions.inc_by(count);
    }

    fn record_dropped(&self, count: u64) {
        self.metrics.dropped_transactions.inc_by(count);
    }

    fn record_error(&self) {
        self.metrics.submit_errors.inc();
    }

    fn record_unavailable(&self) {
        self.metrics.unavailable_responses.inc();
    }
}

const INITIAL_SUBMIT_ERROR_BACKOFF: Duration = Duration::from_millis(500);
const MAX_SUBMIT_ERROR_BACKOFF: Duration = Duration::from_secs(5);
const MAC_SUBMIT_DEADLINE: Duration = Duration::from_secs(600);
const MAC_SUBMIT_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub enum MacSubmitError {
    ProposerChanged,
    Rejected(SubmitError),
    RetryDeadline,
}

impl fmt::Display for MacSubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProposerChanged => {
                f.write_str("relayer returned 409 for the pinned MAC proposer")
            }
            Self::Rejected(error) => write!(f, "relayer rejected the MAC batch: {error}"),
            Self::RetryDeadline => f.write_str("MAC batch acknowledgment deadline expired"),
        }
    }
}

/// Submits batches through a relayer and records each batch outcome.
pub struct RelayerSubmitter {
    url: String,
    http: reqwest::Client,
    stats: Arc<Stats>,
    target_leader: Option<String>,
}

impl RelayerSubmitter {
    pub fn new(url: String, stats: Arc<Stats>, target_leader: Option<String>) -> Self {
        Self {
            url: url.trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
            stats,
            target_leader,
        }
    }

    pub fn new_mac(url: String, stats: Arc<Stats>, target_leader: String) -> Self {
        Self {
            url: url.trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("HTTP client must build"),
            stats,
            target_leader: Some(target_leader),
        }
    }

    /// Returns true only if every payment finalized and the next batch can build on it.
    pub async fn submit(&self, batch: Vec<Tx>) -> bool {
        self.submit_batch("/transactions", batch.len() as u64, batch.encode(), None)
            .await
            .expect("signature streams have no MAC retry deadline")
    }

    pub async fn submit_mac(&self, count: u64, body: bytes::Bytes) -> Result<bool, MacSubmitError> {
        self.submit_batch(
            "/submissions",
            count,
            body,
            Some(Instant::now() + MAC_SUBMIT_DEADLINE),
        )
        .await
    }

    async fn submit_batch(
        &self,
        path: &str,
        count: u64,
        body: bytes::Bytes,
        deadline: Option<Instant>,
    ) -> Result<bool, MacSubmitError> {
        self.stats.record_submitted(count);

        let mut failures = 0u32;
        loop {
            let timeout = deadline.map(|deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(MAC_SUBMIT_TIMEOUT)
            });
            if timeout.is_some_and(|timeout| timeout.is_zero()) {
                return Err(MacSubmitError::RetryDeadline);
            }
            match self.submit_encoded(path, body.clone(), timeout).await {
                Ok(TxStatus::Finalized { height }) => {
                    self.stats.record_finalized(count);
                    debug!(height, count, "relayed batch finalized");
                    return Ok(true);
                }
                Ok(TxStatus::PartiallyFinalized {
                    height,
                    included,
                    filtered,
                }) => {
                    self.stats.record_finalized(included);
                    self.stats.record_filtered(filtered);
                    info!(
                        height,
                        included, filtered, "relayed batch partially finalized, replacing ring"
                    );
                    return Ok(false);
                }
                Ok(TxStatus::Dropped) => {
                    self.stats.record_dropped(count);
                    debug!(count, "relayed batch dropped, replacing ring");
                    return Ok(false);
                }
                Err(SubmitError::Unexpected(409)) if deadline.is_some() => {
                    self.stats.record_error();
                    return Err(MacSubmitError::ProposerChanged);
                }
                Err(error) if deadline.is_some() && is_mac_rejection(&error) => {
                    self.stats.record_error();
                    return Err(MacSubmitError::Rejected(error));
                }
                Err(error) if is_deterministic(&error) => {
                    self.stats.record_error();
                    warn!(error = %error, "relayer rejected batch, replacing ring");
                    return Ok(false);
                }
                Err(error) => {
                    failures = failures.saturating_add(1);
                    let backoff = retry_backoff(failures);
                    let backoff = deadline.map_or(backoff, |deadline| {
                        backoff.min(deadline.saturating_duration_since(Instant::now()))
                    });

                    // A 503 is the relayer or its leader asking for the batch again later, as
                    // a full pool does under sustained load, so it is counted apart from errors
                    // and logged quietly.
                    if matches!(error, SubmitError::ServiceUnavailable) {
                        self.stats.record_unavailable();
                        debug!(
                            backoff_ms = backoff.as_millis(),
                            "relayer unavailable, retrying same batch"
                        );
                    } else {
                        self.stats.record_error();
                        warn!(
                            error = %error,
                            backoff_ms = backoff.as_millis(),
                            "relayer submit error, retrying same batch"
                        );
                    }
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }

    async fn submit_encoded(
        &self,
        path: &str,
        body: bytes::Bytes,
        timeout: Option<Duration>,
    ) -> Result<TxStatus, SubmitError> {
        let mut request = self
            .http
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/octet-stream");
        if let Some(target_leader) = &self.target_leader {
            request = request.header("x-constantinople-relayer-target-leader", target_leader);
        }
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        let response = request
            .body(body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;

        match response.status().as_u16() {
            200 => {
                let bytes = response
                    .bytes()
                    .await
                    .map_err(reqwest::Error::without_url)?;
                serde_json::from_slice(&bytes).map_err(SubmitError::InvalidResponse)
            }
            400 => Err(SubmitError::BadRequest),
            413 => Err(SubmitError::PayloadTooLarge),
            500 => Err(SubmitError::InternalServerError),
            503 => Err(SubmitError::ServiceUnavailable),
            other => Err(SubmitError::Unexpected(other)),
        }
    }
}

const fn is_deterministic(error: &SubmitError) -> bool {
    matches!(
        error,
        SubmitError::BadRequest | SubmitError::PayloadTooLarge
    )
}

fn is_mac_rejection(error: &SubmitError) -> bool {
    match error {
        SubmitError::Unexpected(status) => {
            (300..=499).contains(status) && !matches!(status, 408 | 429)
        }
        _ => is_deterministic(error),
    }
}

pub fn retry_backoff(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(6);
    let base = INITIAL_SUBMIT_ERROR_BACKOFF
        .saturating_mul(1 << exponent)
        .min(MAX_SUBMIT_ERROR_BACKOFF);
    let mut rng = sys_rng();
    let jitter_percent = rng.random_range(75..=125);
    base.mul_f64(f64::from(jitter_percent) / 100.0)
}

#[cfg(test)]
mod tests {
    use super::{MacSubmitError, RelayerSubmitter, Stats};
    use crate::{
        accounts::generate_accounts,
        signer::{Tx, sign_batch},
        submit_presigned_batches,
    };
    use commonware_codec::Encode as _;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Metrics as RuntimeMetrics, Name, Supervisor,
        telemetry::metrics::{Metric, Registered, Registration},
    };
    use std::{
        num::NonZeroU64,
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::mpsc,
    };

    #[tokio::test]
    async fn dropped_batch_discards_the_rest_of_its_ring() {
        // Accept one batch and drop the next while a third is already queued.
        let finalized = json_response(r#"{"status":"finalized","height":7}"#);
        let dropped = json_response(r#"{"status":"dropped"}"#);
        let (url, requests) =
            spawn_response_server(vec![finalized.clone(), dropped, finalized]).await;
        let submitter = RelayerSubmitter::new(url, test_stats(), None);
        let first = test_batch();
        let second = test_batch();
        let replacement = test_batch();
        let expected = [first.encode(), second.encode(), replacement.encode()];

        // The third request must come from the replacement queue.
        let presign =
            Mutex::new([vec![first, second, test_batch()], vec![replacement]].into_iter());
        let run = submit_presigned_batches(submitter, || {
            let (tx, rx) = mpsc::channel(3);
            for batch in presign.lock().unwrap().next().unwrap() {
                tx.try_send(batch).unwrap();
            }
            rx
        });
        tokio::time::timeout(Duration::from_secs(2), run)
            .await
            .unwrap();
        let requests = requests.lock().unwrap();
        assert_eq!(requests.as_slice(), expected);
    }

    #[tokio::test]
    async fn finalized_batch_advances_without_retrying() {
        let stats = test_stats();
        let response = json_response(r#"{"status":"finalized","height":7}"#);
        let (url, requests) = spawn_response_server(vec![response]).await;
        let submitter = RelayerSubmitter::new(url, stats.clone(), Some("aa".to_string()));
        let batch = test_batch();
        let count = batch.len() as u64;

        let complete = tokio::time::timeout(Duration::from_secs(1), submitter.submit(batch))
            .await
            .expect("finalized batch should complete");
        assert!(complete);

        assert_eq!(stats.totals().finalized, count);
        assert_eq!(stats.totals().errors, 0);
        assert_eq!(requests.lock().expect("requests lock").len(), 1);
    }

    #[tokio::test]
    async fn transient_error_retries_same_batch() {
        for (status, unavailable, errors) in [
            ("503 Service Unavailable", 1, 0),
            ("500 Internal Server Error", 0, 1),
        ] {
            let stats = test_stats();
            let finalized = json_response(r#"{"status":"finalized","height":7}"#);
            let (url, requests) =
                spawn_response_server(vec![empty_response(status), finalized]).await;
            let submitter = RelayerSubmitter::new(url, stats.clone(), Some("aa".to_string()));
            let count = test_batch().len() as u64;

            let complete =
                tokio::time::timeout(Duration::from_secs(2), submitter.submit(test_batch()))
                    .await
                    .expect("transient error should be retried");
            assert!(complete);

            let totals = stats.totals();
            assert_eq!(totals.unavailable, unavailable, "{status}");
            assert_eq!(totals.errors, errors, "{status}");
            assert_eq!(totals.finalized, count);
            let requests = requests.lock().expect("requests lock");
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0], requests[1]);
        }
    }

    #[tokio::test]
    async fn mac_backpressure_keeps_the_same_body_and_pinned_target_until_conflict() {
        let stats = test_stats();
        let (url, requests) = spawn_response_server_for(
            vec![
                empty_response("503 Service Unavailable"),
                empty_response("409 Conflict"),
            ],
            Some("aa"),
        )
        .await;
        let submitter = RelayerSubmitter::new_mac(url, stats.clone(), "aa".to_string());
        let body = bytes::Bytes::from_static(b"MAC batch body");

        let error = tokio::time::timeout(
            Duration::from_secs(2),
            submitter.submit_mac(1, body.clone()),
        )
        .await
        .expect("MAC retry should terminate on conflict")
        .expect_err("conflict invalidates the run");

        assert!(matches!(error, MacSubmitError::ProposerChanged));
        assert_eq!(*requests.lock().unwrap(), [body.to_vec(), body.to_vec()]);
        assert_eq!(stats.totals().unavailable, 1);
        assert_eq!(stats.totals().errors, 1);
        assert_eq!(stats.totals().finalized, 0);
    }

    #[tokio::test]
    async fn deterministic_error_advances_without_retrying() {
        let stats = test_stats();
        let (url, requests) = spawn_response_server(vec![empty_response("400 Bad Request")]).await;
        let submitter = RelayerSubmitter::new(url, stats.clone(), Some("aa".to_string()));

        let complete = tokio::time::timeout(Duration::from_secs(1), submitter.submit(test_batch()))
            .await
            .expect("deterministic error should complete");
        assert!(!complete);

        let totals = stats.totals();
        assert_eq!(totals.finalized, 0);
        assert_eq!(totals.errors, 1);
        assert_eq!(requests.lock().expect("requests lock").len(), 1);
    }

    #[tokio::test]
    async fn partial_finalization_records_each_outcome() {
        let stats = test_stats();
        let response = json_response(
            r#"{"status":"partially_finalized","height":7,"included":3,"filtered":1}"#,
        );
        let (url, requests) = spawn_response_server(vec![response]).await;
        let submitter = RelayerSubmitter::new(url, stats.clone(), Some("aa".to_string()));

        let complete = tokio::time::timeout(Duration::from_secs(1), submitter.submit(test_batch()))
            .await
            .expect("partial finalization should complete");
        assert!(!complete);

        let totals = stats.totals();
        assert_eq!(totals.finalized, 3);
        assert_eq!(totals.filtered, 1);
        assert_eq!(totals.dropped, 0);
        assert_eq!(requests.lock().expect("requests lock").len(), 1);
    }

    #[tokio::test]
    async fn dropped_batch_advances_without_retrying() {
        let stats = test_stats();
        let response = json_response(r#"{"status":"dropped"}"#);
        let (url, requests) = spawn_response_server(vec![response]).await;
        let submitter = RelayerSubmitter::new(url, stats.clone(), Some("aa".to_string()));
        let count = test_batch().len() as u64;

        let complete = tokio::time::timeout(Duration::from_secs(1), submitter.submit(test_batch()))
            .await
            .expect("dropped batch should complete");
        assert!(!complete);

        assert_eq!(stats.totals().dropped, count);
        assert_eq!(requests.lock().expect("requests lock").len(), 1);
    }

    #[derive(Clone, Default)]
    struct TestMetrics;

    impl Supervisor for TestMetrics {
        fn name(&self) -> Name {
            Name::default()
        }

        fn child(&self, _label: &'static str) -> Self {
            Self
        }

        fn with_attribute(self, _key: &'static str, _value: impl std::fmt::Display) -> Self {
            self
        }
    }

    impl RuntimeMetrics for TestMetrics {
        fn register<N: Into<String>, H: Into<String>, M: Metric>(
            &self,
            _name: N,
            _help: H,
            metric: M,
        ) -> Registered<M> {
            Registered::with_registration(metric, Registration::from(()))
        }

        fn encode(&self) -> String {
            String::new()
        }
    }

    fn test_stats() -> Arc<Stats> {
        Arc::new(Stats::new(TestMetrics))
    }

    fn test_batch() -> Vec<Tx> {
        let accounts = generate_accounts(4, &commonware_parallel::Sequential);
        let value = NonZeroU64::new(1).expect("test value is non-zero");
        let mut cursor = 0;
        sign_batch(&Sequential, &accounts, value, &mut cursor, 4)
    }

    async fn spawn_response_server(responses: Vec<String>) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
        spawn_response_server_for(responses, None).await
    }

    async fn spawn_response_server_for(
        responses: Vec<String>,
        mac_target: Option<&'static str>,
    ) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test server should bind");
        let addr = listener.local_addr().expect("test server has local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();

        tokio::spawn(async move {
            for response in responses {
                let (mut stream, _) = listener
                    .accept()
                    .await
                    .expect("test server should accept request");
                let body = read_request_body(&mut stream, mac_target).await;
                captured.lock().expect("requests lock").push(body);
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("test server should write response");
            }
        });

        (format!("http://{addr}"), requests)
    }

    async fn read_request_body(
        stream: &mut tokio::net::TcpStream,
        mac_target: Option<&str>,
    ) -> Vec<u8> {
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        let header_end = loop {
            let read = stream
                .read(&mut buffer)
                .await
                .expect("test server should read request");
            if read == 0 {
                panic!("request ended before headers completed");
            }
            request.extend_from_slice(&buffer[..read]);
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
        };
        let headers =
            std::str::from_utf8(&request[..header_end]).expect("request headers are utf8");
        if let Some(target) = mac_target {
            assert!(headers.starts_with("POST /submissions HTTP/1.1\r\n"));
            assert!(headers.lines().any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("x-constantinople-relayer-target-leader")
                        && value.trim() == target
                })
            }));
        }
        let content_length = headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
            .expect("request has content length");
        let request_end = header_end + content_length;
        while request.len() < request_end {
            let read = stream
                .read(&mut buffer)
                .await
                .expect("test server should read request body");
            assert!(read > 0, "request ended before body completed");
            request.extend_from_slice(&buffer[..read]);
        }
        request[header_end..request_end].to_vec()
    }

    fn json_response(body: &str) -> String {
        response("200 OK", "application/json", body)
    }

    fn empty_response(status: &str) -> String {
        response(status, "text/plain", "")
    }

    fn response(status: &str, content_type: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }
}
