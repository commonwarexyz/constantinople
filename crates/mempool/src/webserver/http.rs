//! HTTP handlers for the mempool webserver.

use super::{
    Mailbox,
    actor::{AccountReaderCell, IngestStatus},
    admission::{BodyBudget, BodyPermit, admit_body},
    mailbox::SubmissionLane,
};
use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{Method, StatusCode, header::CONTENT_TYPE},
    middleware::from_fn_with_state,
    routing::{get, post},
};
use commonware_codec::{Copying, Decode, DecodeExt, EncodeSize, FixedSize, RangeCfg};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_formatting::from_hex;
use commonware_http::server;
use commonware_parallel::Strategy;
use commonware_runtime::{
    Listener, Metrics, MonotonicClock, RecvSome, Shutdown, Spawner,
    telemetry::traces::TracedExt as _,
};
use commonware_utils::sys_rng;
use constantinople_primitives::{
    Account, Nonce, PublicKeyCache, SignedTransaction, TransactionPublicKey, TransactionSignature,
    VerifiedTransaction, verify_transactions,
};
use hyper_util::service::TowerToHyperService;
use std::{fmt::Display, sync::Arc};
use tokio::sync::{Semaphore, oneshot};
use tower_http::{
    catch_panic::CatchPanicLayer,
    cors::{Any, CorsLayer},
};
use tracing::info_span;

/// Maximum bytes needed to encode the batch-length prefix.
///
/// `commonware-codec` encodes `Vec` lengths as `u32` varints, which fit in at
/// most 5 bytes.
const MAX_BATCH_LENGTH_PREFIX_BYTES: usize = 5;

/// Minimum bytes needed to encode the batch-length prefix.
const MIN_BATCH_LENGTH_PREFIX_BYTES: usize = 1;

/// Minimum bytes needed to encode a `u64` varint.
const MIN_U64_VARINT_BYTES: usize = 1;

/// Maximum ingress batches admitted to CPU verification concurrently, shared
/// across all POST endpoints.
///
/// Ingress decode and verification run on the strategy's worker pool, which
/// consensus execution and block verification also share. Admitting one
/// batch at a time keeps a burst of relayer posts from queueing CPU bursts
/// ahead of consensus-critical work, while excess requests wait cheaply on
/// the semaphore in the async layer.
///
/// The owned permit is acquired in `verify_body` after the request body is
/// buffered and before the pool job dispatches. It moves into the job itself,
/// so slow uploads and mailbox waits never hold it and a client disconnect
/// cannot release it while the job runs.
pub(super) const MAX_CONCURRENT_INGRESS: usize = 1;

/// Maximum open HTTP connections. A blocking submission holds its connection
/// until its batch resolves, so this bounds concurrent waiting submitters.
const MAX_CONNECTIONS: usize = 1024;

/// Serves `router` on `listener` until the runtime stops.
///
/// # Panics
///
/// Panics if the server fails, so the validator stops rather than running
/// without its mempool API.
pub(super) async fn serve<E, L>(context: E, listener: L, router: Router)
where
    E: Spawner + Metrics + MonotonicClock,
    L: Listener,
    L::Sink: Shutdown,
    L::Stream: RecvSome,
{
    let config = server::Config {
        max_connections: MAX_CONNECTIONS,
        ..server::Config::default()
    };
    server::serve(context, listener, config, TowerToHyperService::new(router))
        .await
        .expect("mempool HTTP server failed");
}

/// Shared state for HTTP handlers.
pub(super) struct AppState<C, P, H, St>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    pub mailbox: Mailbox<C, P, H>,
    pub namespace: &'static [u8],
    pub max_batch_bytes: usize,
    pub strategy: St,
    pub public_key_cache: PublicKeyCache,
    pub account_reader: AccountReaderCell,
    pub ingress_permits: Arc<Semaphore>,
    /// Bounds the request bodies held at once.
    pub body_budget: BodyBudget,
}

type SharedState<C, P, H, St> = Arc<AppState<C, P, H, St>>;

/// Builds the axum [`Router`] for the mempool HTTP API.
pub(super) fn router<C, P, H, St>(state: SharedState<C, P, H, St>) -> Router
where
    C: Digest + Send + Sync + 'static,
    P: PublicKey + Send + Sync + 'static,
    H: Hasher + Send + Sync + 'static,
    H::Digest: Display + Send + Sync,
    St: Strategy + Send + Sync + 'static,
{
    let max_request_bytes = max_request_bytes(state.max_batch_bytes);
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([CONTENT_TYPE]);

    Router::new()
        .route("/transactions", post(submit_batch::<C, P, H, St>))
        .route(
            "/transactions/background",
            post(submit_background_batch::<C, P, H, St>),
        )
        .route("/transactions/ingest", post(ingest_batch::<C, P, H, St>))
        .route("/transactions/{batch_id}", get(fetch_status::<C, P, H, St>))
        .route("/account/{public_key}", get(fetch_account::<C, P, H, St>))
        .layer(DefaultBodyLimit::max(max_request_bytes))
        .layer(from_fn_with_state(state.body_budget.clone(), admit_body))
        .layer(cors)
        // A panic while handling one request fails only that request.
        .layer(CatchPanicLayer::new())
        .with_state(state)
}

pub(super) const fn max_request_bytes(max_batch_bytes: usize) -> usize {
    max_batch_bytes.saturating_add(MAX_BATCH_LENGTH_PREFIX_BYTES)
}

const fn min_signed_transaction_bytes() -> usize {
    TransactionPublicKey::SIZE
        + TransactionPublicKey::SIZE
        + MIN_U64_VARINT_BYTES
        + MIN_U64_VARINT_BYTES
        + TransactionSignature::MIN_SIZE
}

fn max_transaction_count(body_len: usize) -> Option<usize> {
    let payload_len = body_len.saturating_sub(MIN_BATCH_LENGTH_PREFIX_BYTES);
    let max_transactions = payload_len / min_signed_transaction_bytes();
    (max_transactions > 0).then_some(max_transactions)
}

/// Serializes a JSON response body, mapping the (practically impossible)
/// serialization failure to a 500 instead of panicking.
fn ok_json<T: serde::Serialize>(value: &T) -> (StatusCode, String) {
    serde_json::to_string(value)
        .map_or((StatusCode::INTERNAL_SERVER_ERROR, String::new()), |body| {
            (StatusCode::OK, body)
        })
}

/// Accepts a batch of signed transactions as a commonware-codec length-prefixed
/// vector.
///
/// Signatures are verified in parallel using the configured [`Strategy`].
/// Blocks until the batch is fully finalized, partially finalized, or dropped.
///
/// Returns:
/// - `200 OK` with JSON status on finalization or drop.
/// - `400 Bad Request` if the body is empty, any transaction fails to decode,
///   or any signature is invalid.
/// - `413 Payload Too Large` if the batch exceeds the transaction byte budget
///   derived from the server's encoded-block limit.
/// - `503 Service Unavailable` if the pool is full.
async fn submit_batch<C, P, H, St>(
    State(state): State<SharedState<C, P, H, St>>,
    Extension(admission): Extension<BodyPermit>,
    body: Bytes,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    submit_in_lane(state, admission, body, SubmissionLane::Foreground).await
}

/// Accepts a verified transaction batch without waiting for finalization.
///
/// This endpoint is intended for relayers. It uses the same body format and
/// validation path as [`submit_batch`], but returns an empty `202 Accepted`
/// as soon as the actor has accepted the batch for proposal; callers derive
/// transaction digests locally from the batch they signed.
async fn ingest_batch<C, P, H, St>(
    State(state): State<SharedState<C, P, H, St>>,
    Extension(admission): Extension<BodyPermit>,
    body: Bytes,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    let batch = match verify_body::<P, H, _>(&state, admission, body).await {
        Ok(batch) => batch,
        Err(status) => return (status, String::new()),
    };

    let Some(result_rx) =
        state
            .mailbox
            .try_ingest(batch.batch_id, batch.digests, batch.transactions)
    else {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    };

    match result_rx.await {
        Ok(IngestStatus::Accepted) => (StatusCode::ACCEPTED, String::new()),
        Ok(IngestStatus::Dropped) => (StatusCode::SERVICE_UNAVAILABLE, String::new()),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, String::new()),
    }
}

/// Accepts a batch through the background lane and waits for its outcome.
async fn submit_background_batch<C, P, H, St>(
    State(state): State<SharedState<C, P, H, St>>,
    Extension(admission): Extension<BodyPermit>,
    body: Bytes,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    submit_in_lane(state, admission, body, SubmissionLane::Background).await
}

async fn submit_in_lane<C, P, H, St>(
    state: SharedState<C, P, H, St>,
    admission: BodyPermit,
    body: Bytes,
    lane: SubmissionLane,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    let batch = match verify_body::<P, H, _>(&state, admission, body).await {
        Ok(batch) => batch,
        Err(status) => return (status, String::new()),
    };

    let Some(result_rx) =
        state
            .mailbox
            .try_submit_in_lane(lane, batch.batch_id, batch.digests, batch.transactions)
    else {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    };

    result_rx.await.map_or_else(
        |_| (StatusCode::INTERNAL_SERVER_ERROR, String::new()),
        |status| ok_json(&status),
    )
}

struct VerifiedBatch<H>
where
    H: Hasher,
{
    batch_id: String,
    transactions: Vec<VerifiedTransaction<H>>,
    digests: Vec<H::Digest>,
}

async fn verify_body<P, H, St>(
    state: &AppState<impl Digest, P, H, St>,
    admission: BodyPermit,
    body: Bytes,
) -> Result<VerifiedBatch<H>, StatusCode>
where
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    if body.len() > max_request_bytes(state.max_batch_bytes) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let Some(max_transactions) = max_transaction_count(body.len()) else {
        return Err(StatusCode::BAD_REQUEST);
    };

    // Admission control: the owned permit moves into the pool job below, so
    // it is held for exactly the job's lifetime. A client disconnect drops
    // the handler future but cannot release the permit while the
    // uncancellable job still occupies the pool.
    let Ok(permit) = state.ingress_permits.clone().acquire_owned().await else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };

    // Pool threads have an empty tracing context, so capture the caller's span explicitly.
    let parent = tracing::Span::current();
    let max_batch_bytes = state.max_batch_bytes;
    let namespace = state.namespace;
    let public_key_cache = state.public_key_cache.clone();
    let work_size = body.len();
    let strategy = state.strategy.clone();
    let job = move || {
        let _permit = permit;
        // The body's reservation lasts as long as the job holds the body.
        let _admission = admission;
        let batch_id = H::hash(&[body.as_ref()]).to_string();

        let decode = info_span!(
            parent: &parent,
            "mempool.ingress.decode",
            bytes = body.len().traced(),
            txs = tracing::field::Empty,
        )
        .entered();

        // Retained fields must not keep the entire request allocation alive.
        let cfg = (RangeCfg::new(1..=max_transactions), ());
        let transactions = Vec::<SignedTransaction<H>>::decode_cfg(Copying(body.as_ref()), &cfg)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        decode.record("txs", transactions.len().traced());
        drop(decode);

        let total_bytes: usize = transactions.iter().map(EncodeSize::encode_size).sum();
        if total_bytes > max_batch_bytes {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }

        let verify = info_span!(
            parent: &parent,
            "mempool.ingress.verify",
            txs = transactions.len().traced(),
            bytes = total_bytes.traced(),
        )
        .entered();
        if !verify_transactions::<H, _>(
            namespace,
            &mut sys_rng(),
            &public_key_cache,
            &transactions,
            &strategy,
        ) {
            return Err(StatusCode::BAD_REQUEST);
        }
        drop(verify);

        let digests = transactions
            .iter()
            .map(|transaction| *transaction.message_digest())
            .collect();

        Ok(VerifiedBatch {
            batch_id,
            transactions,
            digests,
        })
    };

    // Cheap decode failures must not train the scheduler to run expensive
    // valid batches on the async worker, so this job always hands off while
    // signature verification inside it keeps adaptive scheduling. The
    // scheduler inlines a call site only after an awaited future has measured
    // its hand-off round trip, so the spawned future is dropped and the
    // result returns over a channel.
    let (verified_tx, verified_rx) = oneshot::channel();
    drop(state.strategy.spawn(work_size, move |_| {
        let _ = verified_tx.send(job());
    }));
    verified_rx
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
}

/// Returns the latest known status for a submitted batch.
async fn fetch_status<C, P, H, St>(
    State(state): State<SharedState<C, P, H, St>>,
    Path(batch_id): Path<String>,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    let Some(status) = state.mailbox.query_status(batch_id).await else {
        return (StatusCode::NOT_FOUND, String::new());
    };

    // Hex-encoding digest lists (partially finalized batches only) is O(txs)
    // formatting, so it runs on the strategy's pool. Every other status is
    // constant-size.
    if let Some(work_size) = status.digest_list_len() {
        return state
            .strategy
            .spawn(work_size, move |_| ok_json(&status.to_wire()))
            .await;
    }
    ok_json(&status.to_wire())
}

/// Returns the committed account for the hex-encoded public key.
///
/// Responds with:
/// - `200 OK` and account JSON if the account exists.
/// - `404 Not Found` if the account has not been written.
/// - `400 Bad Request` if the path is not a valid public key hex string.
/// - `503 Service Unavailable` if the state database has not been attached yet
///   or the account state cannot be read.
async fn fetch_account<C, P, H, St>(
    State(state): State<SharedState<C, P, H, St>>,
    Path(public_key): Path<String>,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    let Some(bytes) = from_hex(&public_key) else {
        return (StatusCode::BAD_REQUEST, String::new());
    };
    if bytes.len() != TransactionPublicKey::SIZE {
        return (StatusCode::BAD_REQUEST, String::new());
    }
    let public_key = match TransactionPublicKey::decode(bytes) {
        Ok(public_key) => public_key,
        Err(_) => return (StatusCode::BAD_REQUEST, String::new()),
    };

    let Some(reader) = state.account_reader.get() else {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    };

    match reader.get(public_key).await {
        Ok(Some(account)) => ok_json(&AccountResponse::from(account)),
        Ok(None) => (StatusCode::NOT_FOUND, String::new()),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, String::new()),
    }
}

#[derive(serde::Serialize)]
struct AccountResponse {
    balance: u64,
    nonce: NonceResponse,
}

#[derive(serde::Serialize)]
struct NonceResponse {
    base: u64,
    bitmap: u64,
}

impl From<Account> for AccountResponse {
    fn from(account: Account) -> Self {
        Self {
            balance: account.balance,
            nonce: NonceResponse::from(account.nonce),
        }
    }
}

impl From<Nonce> for NonceResponse {
    fn from(nonce: Nonce) -> Self {
        Self {
            base: nonce.base,
            bitmap: nonce.bitmap,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            TxStatus,
            mailbox::{Message, SubmissionLane},
        },
        AccountReaderCell, AppState, BodyBudget, MAX_CONCURRENT_INGRESS, PublicKeyCache, Semaphore,
        router,
    };
    use crate::webserver::{AccountReader, AccountsUnavailable};
    use axum::{
        body::{Body, Bytes},
        http::{Method, Request, StatusCode, header},
    };
    use commonware_codec::Encode;
    use commonware_cryptography::{Signer, sha256};
    use commonware_cryptography_curve25519::signing as ed25519;
    use commonware_formatting::hex;
    use commonware_http::client::{self, Client};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Clock as _, Metrics, Network as _, Runner as _, Spawner, Supervisor as _, deterministic,
    };
    use commonware_utils::NZUsize;
    use constantinople_primitives::{Account, Transaction, TransactionPublicKey};
    use core::num::NonZeroU64;
    use futures::future::{BoxFuture, FutureExt as _};
    use http_body_util::Full;
    use std::{sync::Arc, time::Duration};
    use tokio::sync::mpsc;
    use tower::ServiceExt;

    const HTTP_TEST_NAMESPACE: &[u8] = b"mempool-http-test";

    type TestMessage = Message<sha256::Digest, ed25519::VerifyingKey, sha256::Sha256>;

    fn test_router_with_receiver(
        context: impl Spawner + Metrics,
        max_batch_bytes: usize,
    ) -> (axum::Router, mpsc::Receiver<TestMessage>) {
        test_router_parts(
            context,
            max_batch_bytes,
            Arc::new(std::sync::OnceLock::new()),
            None,
        )
    }

    fn test_router_parts(
        context: impl Spawner + Metrics,
        max_batch_bytes: usize,
        account_reader: AccountReaderCell,
        body_budget: Option<BodyBudget>,
    ) -> (axum::Router, mpsc::Receiver<TestMessage>) {
        let (sender, receiver) = mpsc::channel(1);
        let overflow = super::super::mailbox::Overflow::new(context.child("mailbox"));
        let state = Arc::new(AppState {
            mailbox: super::super::mailbox::Mailbox::new(sender, overflow),
            namespace: HTTP_TEST_NAMESPACE,
            max_batch_bytes,
            strategy: Sequential,
            public_key_cache: PublicKeyCache::new(context, NZUsize!(16)),
            account_reader,
            ingress_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_INGRESS)),
            body_budget: body_budget.unwrap_or_else(|| {
                BodyBudget::for_max_request(super::max_request_bytes(max_batch_bytes))
            }),
        });

        (
            router::<sha256::Digest, ed25519::VerifyingKey, sha256::Sha256, Sequential>(state),
            receiver,
        )
    }

    fn test_router(context: impl Spawner + Metrics, max_batch_bytes: usize) -> axum::Router {
        test_router_with_receiver(context, max_batch_bytes).0
    }

    fn signed_body(count: usize) -> bytes::Bytes {
        let signer = ed25519::SigningKey::from_seed(1);
        let recipient = ed25519::SigningKey::from_seed(2).public_key();
        let transaction = Transaction::new(
            TransactionPublicKey::ed25519(signer.public_key()),
            TransactionPublicKey::ed25519(recipient),
            NonZeroU64::new(1).expect("non-zero"),
            0,
        )
        .seal_and_sign(&signer, HTTP_TEST_NAMESPACE, &mut sha256::Sha256::default());
        vec![transaction; count].encode()
    }

    #[test]
    fn verified_transaction_does_not_retain_request_body() {
        commonware_runtime::deterministic::Runner::default().start(|context| async move {
            let (app, mut receiver) =
                test_router_with_receiver(context.child("router"), 4 * 1024 * 1024);
            let body: Arc<[u8]> = signed_body(128).as_ref().into();
            let owner = Arc::downgrade(&body);
            let request = Request::builder()
                .method("POST")
                .uri("/transactions")
                .body(Body::from(bytes::Bytes::from_owner(body)))
                .expect("request should build");
            let request_task = context.child("request").spawn(move |_| async move {
                app.oneshot(request).await.expect("router should respond")
            });

            let Message::Submit {
                mut transactions,
                result,
                ..
            } = receiver.recv().await.expect("submission should arrive")
            else {
                panic!("expected submission");
            };

            // A surviving transaction must not retain the rest of its submission.
            assert_eq!(transactions.len(), 128);
            let transaction = transactions.pop().unwrap();
            drop(transactions);
            result
                .expect("blocking submission should have a waiter")
                .send(TxStatus::Finalized { height: 7 })
                .expect("handler should await the result");
            let response = request_task.await.expect("request task should finish");

            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                owner.upgrade().is_none(),
                "transaction retained request body"
            );
            assert!(transaction.value().sender().is_some());
        });
    }

    #[test]
    fn router_accepts_requests_above_axum_default_limit() {
        commonware_runtime::deterministic::Runner::default().start(|context| async move {
            let app = test_router(context, 4 * 1024 * 1024);
            let request = Request::builder()
                .method("POST")
                .uri("/transactions")
                .body(Body::from(vec![0u8; 2 * 1024 * 1024 + 1]))
                .expect("request should build");

            let response = app.oneshot(request).await.expect("router should respond");

            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        });
    }

    #[test]
    fn router_rejects_malformed_length_prefix_without_panicking() {
        commonware_runtime::deterministic::Runner::default().start(|context| async move {
            let app = test_router(context, 4 * 1024 * 1024);
            let request = Request::builder()
                .method("POST")
                .uri("/transactions")
                .body(Body::from(u32::MAX.encode()))
                .expect("request should build");

            // A panic here (rather than a clean rejection) would fail the test.
            let response = app.oneshot(request).await.expect("router should respond");

            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        });
    }

    #[test]
    fn background_endpoint_routes_blocking_submission() {
        commonware_runtime::deterministic::Runner::default().start(|context| async move {
            let (app, mut receiver) =
                test_router_with_receiver(context.child("router"), 4 * 1024 * 1024);
            let request = Request::builder()
                .method("POST")
                .uri("/transactions/background")
                .body(Body::from(signed_body(1)))
                .expect("request should build");
            let request_task = context.child("request").spawn(move |_| async move {
                app.oneshot(request).await.expect("router should respond")
            });

            let message = receiver.recv().await.expect("submission should arrive");
            match message {
                Message::Submit {
                    lane,
                    result,
                    ingest_result,
                    ..
                } => {
                    assert_eq!(lane, SubmissionLane::Background);
                    assert!(ingest_result.is_none());
                    result
                        .expect("blocking submission should have a waiter")
                        .send(TxStatus::Finalized { height: 7 })
                        .expect("handler should await the result");
                }
                _ => panic!("expected submission"),
            }

            let response = request_task.await.expect("request task should finish");
            assert_eq!(response.status(), StatusCode::OK);
        });
    }

    #[test]
    fn router_allows_explorer_account_preflight() {
        commonware_runtime::deterministic::Runner::default().start(|context| async move {
            let app = test_router(context, 4 * 1024 * 1024);
            let request = Request::builder()
                .method(Method::OPTIONS)
                .uri("/account/00")
                .header(header::ORIGIN, "http://127.0.0.1:5173")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .body(Body::empty())
                .expect("request should build");

            let response = app.oneshot(request).await.expect("router should respond");

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
                Some(&header::HeaderValue::from_static("*")),
            );
        });
    }

    /// An account reader whose lookups panic.
    struct PanickingReader;

    impl AccountReader for PanickingReader {
        fn get<'a>(
            &'a self,
            _: TransactionPublicKey,
        ) -> BoxFuture<'a, Result<Option<Account>, AccountsUnavailable>> {
            async { panic!("account lookup failed") }.boxed()
        }
    }

    fn request(method: Method, uri: String, body: Bytes) -> Request<Full<Bytes>> {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Full::new(body))
            .expect("request should build")
    }

    #[test]
    fn handler_panic_fails_only_its_request() {
        deterministic::Runner::default().start(|context| async move {
            let account_reader: AccountReaderCell = Arc::new(std::sync::OnceLock::new());
            let reader: Arc<dyn AccountReader> = Arc::new(PanickingReader);
            assert!(account_reader.set(reader).is_ok());
            let (app, _receiver) = test_router_parts(
                context.child("router"),
                4 * 1024 * 1024,
                account_reader,
                None,
            );
            let address: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
            let listener = context.bind(address).await.expect("bind");
            context
                .child("http")
                .spawn(move |context| super::serve(context, listener, app));
            let client =
                Client::<_, Full<Bytes>>::new(context.child("client"), client::Config::default())
                    .expect("client");

            // The panicking lookup fails its own request with a 500.
            let key = TransactionPublicKey::ed25519(ed25519::SigningKey::from_seed(1).public_key());
            let lookup = request(
                Method::GET,
                format!("http://{address}/account/{}", hex(&key.encode())),
                Bytes::new(),
            );
            let response = client.request(lookup).await.expect("lookup response");
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

            // The server and runtime keep serving later requests.
            let submit = request(
                Method::POST,
                format!("http://{address}/transactions"),
                Bytes::from_static(b"not a batch"),
            );
            let response = client.request(submit).await.expect("submit response");
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        });
    }

    #[test]
    fn exhausted_body_budget_rejects_before_reading() {
        deterministic::Runner::default().start(|context| async move {
            let max_batch_bytes = 4 * 1024 * 1024;
            let max_request = super::max_request_bytes(max_batch_bytes);
            let (app, _receiver) = test_router_parts(
                context.child("router"),
                max_batch_bytes,
                Arc::new(std::sync::OnceLock::new()),
                Some(BodyBudget::new(max_request, max_request)),
            );
            let post = |length: usize, body: Body| {
                Request::builder()
                    .method("POST")
                    .uri("/transactions")
                    .header(header::CONTENT_LENGTH, length)
                    .body(body)
                    .expect("request should build")
            };

            // A slow upload of a maximum-size body holds the whole budget.
            let stalled = post(
                max_request,
                Body::from_stream(futures::stream::pending::<Result<Bytes, std::io::Error>>()),
            );
            let upload = app.clone();
            let stalled = context
                .child("upload")
                .spawn(move |_| async move { upload.oneshot(stalled).await });
            context.sleep(Duration::from_millis(10)).await;

            let response = app
                .clone()
                .oneshot(post(11, Body::from("not a batch")))
                .await
                .expect("router should respond");
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

            // Dropping the stalled upload returns its reservation.
            stalled.abort();
            context.sleep(Duration::from_millis(10)).await;
            let response = app
                .oneshot(post(11, Body::from("not a batch")))
                .await
                .expect("router should respond");
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        });
    }
}
