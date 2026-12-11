use commonware_http::{
    client::Connector,
    rt::{Executor, Timer},
};
use commonware_runtime::{
    MonotonicClock, Network, RecvSome, Resolver, Shutdown, SinkOf, Spawner, StreamOf,
};
pub use exoware_sdk::{ClientBuildError as StoreClientBuildError, StoreClient};
use exoware_sdk::{
    ClientError, ConnectRequestCompression, RetryConfig, StoreClientBuilder,
    transport::{BalancedHttp2Config, Runtime},
};
use std::time::Duration;

/// Bounds DNS resolution and every TCP connection attempt to the Store.
const STORE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Failure from the adapter's startup readiness check.
#[derive(Debug, thiserror::Error)]
pub enum StoreReadinessError {
    /// The Store answered the probe but did not report readiness.
    #[error("Store readiness probe returned a non-success response")]
    NotReady,
    /// The Store could not answer the probe.
    #[error("Store readiness probe failed")]
    Probe(#[source] ClientError),
}

/// Builds a Store client whose explicit key takes precedence over the SDK environment fallback.
pub fn store_client(
    url: &str,
    api_key: Option<&str>,
) -> Result<StoreClient, StoreClientBuildError> {
    // A lagging Store should be checked again promptly without increasing the
    // SDK's read attempt budget. This also caps other retryable read errors.
    store_client_builder(url, api_key)
        .retry_config(RetryConfig::standard().with_max_backoff(Duration::from_millis(100)))
        .build()
}

/// Balances uploads across connections and compresses large writer batches.
/// Writer RPCs use the SDK's 30-second deadline. Requests run on the ambient
/// tokio runtime, so only tests against tokio-bound Stores use it.
#[cfg(test)]
pub(crate) fn writer_store_client(
    url: &str,
    api_key: Option<&str>,
) -> Result<StoreClient, StoreClientBuildError> {
    writer_store_client_builder(url, api_key).build()
}

/// Builds a writer Store client whose connections, connection tasks,
/// deadlines and retry backoff run on `context`. It balances uploads across
/// HTTP/2 connections and compresses large batches.
///
/// `context` supervises the client's connection tasks, so it must outlive
/// the client.
pub fn writer_store_client_on<E>(
    context: &E,
    url: &str,
    api_key: Option<&str>,
) -> Result<StoreClient, StoreClientBuildError>
where
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let runtime = Runtime::new(
        Executor::new(context.child("executor")),
        Timer::new(context.child("timer")),
        Connector::new(context.child("connector"), STORE_CONNECT_TIMEOUT),
    );
    writer_store_client_builder(url, api_key)
        .runtime(runtime)
        .build()
}

fn writer_store_client_builder(url: &str, api_key: Option<&str>) -> StoreClientBuilder {
    store_client_builder(url, api_key)
        .balanced_http2_transport(BalancedHttp2Config::default())
        .connect_request_compression(ConnectRequestCompression::Zstd { level: -1 })
}

fn store_client_builder(url: &str, api_key: Option<&str>) -> StoreClientBuilder {
    let builder = StoreClient::builder().url(url);
    match api_key {
        Some(api_key) => builder.api_key(api_key),
        None => builder,
    }
}

/// Requires one successful Store readiness response.
pub async fn require_store_ready(client: &StoreClient) -> Result<(), StoreReadinessError> {
    match client.ready().await {
        Ok(true) => Ok(()),
        Ok(false) => Err(StoreReadinessError::NotReady),
        Err(error) => Err(StoreReadinessError::Probe(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        StoreClientBuildError, StoreReadinessError, require_store_ready, store_client,
        writer_store_client,
    };
    use axum::{
        Router,
        extract::State,
        http::{
            HeaderMap, StatusCode,
            header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE},
        },
        routing::get,
    };
    use bytes::Bytes;
    use exoware_sdk::API_KEY_ENV;
    use std::{
        process::{Command, Output},
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::{sync::mpsc, time::Instant};

    async fn read_retry_case(
        failures: usize,
        status: StatusCode,
        error_body: &'static str,
    ) -> (
        Result<Option<Bytes>, exoware_sdk::ClientError>,
        Vec<Instant>,
    ) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = requests.clone();
        let app = Router::new().route(
            "/store.query.v1.Service/Get",
            axum::routing::post(move |headers: HeaderMap, body: Bytes| {
                let requests = observed.clone();
                async move {
                    assert_eq!(headers[CONTENT_TYPE], "application/proto");

                    // These protobuf fields pin key="key" and the Store sequence
                    // floor at 42 on every physical attempt.
                    assert_eq!(body.as_ref(), b"\x0a\x03key\x10\x2a");
                    let mut requests = requests.lock().expect("request lock poisoned");
                    requests.push(Instant::now());
                    if requests.len() <= failures {
                        (
                            status,
                            [(CONTENT_TYPE, "application/json")],
                            error_body.as_bytes(),
                        )
                    } else {
                        (
                            StatusCode::OK,
                            [(CONTENT_TYPE, "application/proto")],
                            b"\x0a\x05value".as_slice(),
                        )
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("retry listener should bind");
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = store_client(&url, None).unwrap().unprefixed();
        let result = client
            .query()
            .get_with_min_sequence_number(&Bytes::from_static(b"key"), 42)
            .await;
        server.abort();
        let requests = requests.lock().expect("request lock poisoned").clone();
        (result, requests)
    }

    // Real time: with paused time, tokio would skip ahead to the client's request timeout while
    // a request is on the loopback connection.
    #[tokio::test]
    async fn read_retries_preserve_floor_and_cap_server_hint_on_the_wire() {
        // RetryInfo encodes a one-second hint. Both retries must use the 100 ms cap.
        let (result, requests) = read_retry_case(
            2,
            StatusCode::CONFLICT,
            r#"{"code":"aborted","message":"Store is behind","details":[{"type":"google.rpc.RetryInfo","value":"CgIIAQ=="}]}"#,
        )
        .await;

        assert_eq!(result.unwrap(), Some(Bytes::from_static(b"value")));
        assert_eq!(requests.len(), 3);
        for pair in requests.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(gap >= Duration::from_millis(100), "{gap:?}");
            assert!(gap < Duration::from_secs(1), "{gap:?}");
        }
    }

    async fn readiness(
        State((status, requests)): State<(StatusCode, Arc<AtomicUsize>)>,
    ) -> StatusCode {
        requests.fetch_add(1, Ordering::SeqCst);
        status
    }

    async fn readiness_server(
        status: StatusCode,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let requests = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/ready", get(readiness))
            .with_state((status, requests.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("readiness listener should bind");
        let address = listener
            .local_addr()
            .expect("readiness listener should have an address");
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("readiness server should run");
        });

        (format!("http://{address}"), requests, task)
    }

    async fn capture_authorization(
        State(sender): State<mpsc::UnboundedSender<Option<String>>>,
        headers: HeaderMap,
    ) -> StatusCode {
        let authorization = headers.get(AUTHORIZATION).map(|value| {
            value
                .to_str()
                .expect("authorization should be ASCII")
                .to_string()
        });
        sender
            .send(authorization)
            .expect("authorization receiver should remain open");
        StatusCode::UNAUTHORIZED
    }

    async fn capture_content_encoding(
        State(sender): State<mpsc::UnboundedSender<Option<String>>>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        assert_eq!(headers[CONTENT_TYPE], "application/proto");
        assert!(!headers.contains_key("connect-content-encoding"));
        assert!(body.starts_with(b"\x28\xb5\x2f\xfd"));

        let content_encoding = headers.get(CONTENT_ENCODING).map(|value| {
            value
                .to_str()
                .expect("content-encoding should be ASCII")
                .to_string()
        });
        sender
            .send(content_encoding)
            .expect("content-encoding receiver should remain open");
        StatusCode::UNAUTHORIZED
    }

    async fn content_encoding_sent() -> Option<String> {
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let app = Router::new()
            .fallback(capture_content_encoding)
            .with_state(sender);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("content-encoding listener should bind");
        let address = listener
            .local_addr()
            .expect("content-encoding listener should have an address");
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("content-encoding server should run");
        });
        let client = writer_store_client(&format!("http://{address}"), None)
            .expect("writer client should build");
        let client = client.unprefixed();

        // Stay above connectrpc's minimum-size compression policy (1 KiB) so
        // the header reflects a body that was actually compressed.
        let value = vec![0u8; 8192];
        let _ = client
            .ingest()
            .put(&Bytes::from_static(b"key"), value.as_slice())
            .await;
        let content_encoding = receiver
            .recv()
            .await
            .expect("content-encoding request should arrive");
        task.abort();
        content_encoding
    }

    async fn authorization_sent(api_key: Option<&str>) -> Option<String> {
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let app = Router::new()
            .fallback(capture_authorization)
            .with_state(sender);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("authorization listener should bind");
        let address = listener
            .local_addr()
            .expect("authorization listener should have an address");
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("authorization server should run");
        });
        let client = store_client(&format!("http://{address}"), api_key)
            .expect("authorization client should build");
        let client = client.unprefixed();
        let _ = client.query().get(&Bytes::from_static(b"key")).await;
        let authorization = receiver
            .recv()
            .await
            .expect("authorization request should arrive");
        task.abort();
        authorization
    }

    fn run_in_child(case: &str, environment_key: Option<&str>) -> Output {
        let mut command = Command::new(std::env::current_exe().expect("test binary path"));
        command.args([case, "--exact", "--ignored", "--nocapture"]);
        match environment_key {
            Some(key) => {
                command.env(API_KEY_ENV, key);
            }
            None => {
                command.env_remove(API_KEY_ENV);
            }
        }
        command.output().expect("child test process should run")
    }

    fn assert_child_passes(case: &str, environment_key: Option<&str>) {
        let output = run_in_child(case, environment_key);
        assert!(
            output.status.success(),
            "{case} failed in a child process\nstdout\n{}\nstderr\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed"),
            "{case} must execute exactly one child test"
        );
    }

    #[test]
    fn builds_with_explicit_key() {
        store_client("https://store.example.com", Some("read-key"))
            .expect("explicit key should build");
    }

    #[test]
    fn rejects_invalid_explicit_key() {
        let error = store_client("https://store.example.com", Some("invalid\nkey"))
            .expect_err("invalid key should fail");

        assert!(matches!(error, StoreClientBuildError::InvalidApiKey));
    }

    #[tokio::test]
    async fn writer_client_builds_in_runtime() {
        writer_store_client("https://store.example.com", Some("write-key"))
            .expect("writer client should build");
    }

    #[tokio::test]
    async fn writer_client_compresses_put_bodies_on_the_wire() {
        assert_eq!(content_encoding_sent().await.as_deref(), Some("zstd"));
    }

    #[test]
    fn explicit_key_wins_over_environment_on_the_wire() {
        assert_child_passes(
            "store::tests::child_explicit_key_wins_over_environment_on_the_wire",
            Some("environment-key"),
        );
    }

    #[test]
    fn absent_key_sends_no_authorization_on_the_wire() {
        assert_child_passes(
            "store::tests::child_absent_key_sends_no_authorization_on_the_wire",
            None,
        );
    }

    #[tokio::test]
    #[ignore = "run by explicit_key_wins_over_environment_on_the_wire in a child process"]
    async fn child_explicit_key_wins_over_environment_on_the_wire() {
        assert_eq!(
            authorization_sent(Some("read-key")).await.as_deref(),
            Some("Bearer read-key")
        );
    }

    #[tokio::test]
    #[ignore = "run by absent_key_sends_no_authorization_on_the_wire in a child process"]
    async fn child_absent_key_sends_no_authorization_on_the_wire() {
        assert_eq!(authorization_sent(None).await, None);
    }

    #[tokio::test]
    async fn readiness_succeeds_after_exactly_one_probe() {
        let (url, requests, task) = readiness_server(StatusCode::OK).await;
        let client = store_client(&url, None).expect("client should build");

        require_store_ready(&client)
            .await
            .expect("Store should be ready");

        assert_eq!(requests.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn readiness_rejects_non_success_after_exactly_one_probe() {
        let (url, requests, task) = readiness_server(StatusCode::SERVICE_UNAVAILABLE).await;
        let client = store_client(&url, None).expect("client should build");

        let error = require_store_ready(&client)
            .await
            .expect_err("Store should not be ready");

        assert!(matches!(error, StoreReadinessError::NotReady));
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn readiness_rejects_transport_errors() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("temporary listener should bind");
        let address = listener
            .local_addr()
            .expect("temporary listener should have an address");
        drop(listener);
        let client = store_client(&format!("http://{address}"), None)
            .expect("client should build for a closed address");

        let error = require_store_ready(&client)
            .await
            .expect_err("closed address should fail");

        assert!(matches!(error, StoreReadinessError::Probe(_)));
    }

    /// The Exoware simulator is tokio-bound, so it runs on its own thread while
    /// the writer client runs on the io_uring runtime, which must never enter
    /// a tokio runtime.
    #[test]
    fn writer_put_runs_on_io_uring_without_tokio() {
        use commonware_runtime::{Runner as _, Supervisor as _, iouring};
        use exoware_sdk::{StoreWriteBatch, keys::Key};

        let (url_tx, url_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let simulator = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("simulator runtime");
            runtime.block_on(async move {
                let (server, url) = exoware_simulator::open_temp()
                    .await
                    .expect("spawn simulator");
                url_tx.send(url).expect("send simulator URL");
                let _ = stop_rx.await;
                server.abort();
            });
        });
        let url = url_rx.recv().expect("simulator URL");

        iouring::Runner::default().start(|context| async move {
            assert!(tokio::runtime::Handle::try_current().is_err());
            let store = super::writer_store_client_on(&context.child("store"), &url, None)
                .expect("writer client builds");
            let mut batch = StoreWriteBatch::new();
            batch
                .push(
                    &store.unprefixed(),
                    &Key::from_static(b"io-uring"),
                    Bytes::from_static(b"value"),
                )
                .expect("stage row");
            let sequence = batch.commit(&store).await.expect("put commits");
            assert!(sequence > 0);
            assert!(tokio::runtime::Handle::try_current().is_err());
        });

        let _ = stop_tx.send(());
        simulator.join().expect("simulator thread");
    }
}
