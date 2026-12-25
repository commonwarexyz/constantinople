//! HTTP handlers for the mempool webserver.

use super::{
    Mailbox,
    actor::{AccountReaderCell, IngestStatus, Submitted},
    mailbox::SubmissionLane,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{Method, StatusCode, header::CONTENT_TYPE},
    routing::{get, post},
};
use commonware_codec::{Copying, Decode, DecodeExt, EncodeSize, FixedSize, RangeCfg};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_formatting::from_hex;
use commonware_parallel::Strategy;
use commonware_runtime::telemetry::traces::TracedExt as _;
use constantinople_primitives::{
    Account, AccountKey, SLOT_COUNT, SignedTransaction, TransactionSignature, verify_transactions,
};
use std::{
    fmt::Display,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::sync::{Semaphore, oneshot};
use tower_http::cors::{Any, CorsLayer};
use tracing::info_span;

/// Maximum bytes needed to encode the batch-length prefix.
///
/// `commonware-codec` encodes `Vec` lengths as `u32` varints, which fit in at
/// most 5 bytes.
const MAX_BATCH_LENGTH_PREFIX_BYTES: usize = 5;

/// Minimum bytes needed to encode the batch-length prefix.
const MIN_BATCH_LENGTH_PREFIX_BYTES: usize = 1;

/// Default limit on concurrent verification jobs across all POST endpoints.
///
/// When ingress shares workers with consensus, admitting one batch at a time
/// bounds the work that can queue ahead of block verification. The same limit
/// applies when ingress has its own pool.
///
/// `verify_body` takes a permit after buffering the body. The job owns it
/// until verification ends, even if the client disconnects. Slow uploads
/// and mailbox waits hold no permit.
pub(super) const MAX_CONCURRENT_INGRESS: usize = 1;

/// Ingress batches admitted to verification at once, when overridden at startup.
pub(super) static INGRESS_PERMITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(MAX_CONCURRENT_INGRESS);

/// Whether the actor serves proposal requests ahead of other queued messages and between bounded
/// slices of block-report bookkeeping.
pub(super) static PROPOSE_PRIORITY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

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
    /// Bytes the background lane may hold, with one maximum proposal reserved
    /// for foreground submissions.
    pub background_capacity: usize,
    /// Bytes queued in the background lane, as of the actor's last processed
    /// message.
    pub background_bytes: Arc<AtomicUsize>,
    pub strategy: St,
    pub account_reader: AccountReaderCell,
    pub ingress_permits: Arc<Semaphore>,
    /// Only the next background request waits alongside foreground requests.
    pub background_waiter: tokio::sync::Mutex<()>,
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
        .route(
            "/account/{public_key}",
            get(fetch_account).with_state(state.account_reader.clone()),
        )
        .layer(DefaultBodyLimit::max(max_request_bytes))
        .layer(cors)
        .with_state(state)
}

const fn max_request_bytes(max_batch_bytes: usize) -> usize {
    max_batch_bytes.saturating_add(MAX_BATCH_LENGTH_PREFIX_BYTES)
}

const fn min_signed_transaction_bytes() -> usize {
    constantinople_primitives::Transaction::<commonware_cryptography::blake3::Digest>::MIN_SIZE
        + TransactionSignature::SIZE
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
/// - `200 OK` with JSON status on finalization or drop. A batch the pool has
///   no room for is dropped.
/// - `400 Bad Request` if the body is empty, any transaction fails to decode,
///   or any signature is invalid.
/// - `413 Payload Too Large` if the batch exceeds the transaction byte budget
///   derived from the server's encoded-block limit.
/// - `503 Service Unavailable` if the actor's mailbox is full.
async fn submit_batch<C, P, H, St>(
    State(state): State<SharedState<C, P, H, St>>,
    body: Bytes,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    submit_in_lane(state, body, SubmissionLane::Foreground).await
}

/// Accepts a verified transaction batch without waiting for finalization.
///
/// This endpoint is intended for relayers. It uses the same body format and
/// validation path as [`submit_batch`], but returns an empty `202 Accepted`
/// as soon as the actor has accepted the batch for proposal; callers derive
/// transaction digests locally from the batch they signed.
async fn ingest_batch<C, P, H, St>(
    State(state): State<SharedState<C, P, H, St>>,
    body: Bytes,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    let batch = match verify_body::<P, H, _>(&state, body, SubmissionLane::Foreground).await {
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
///
/// Answers like [`submit_batch`], except that a batch refused because the
/// lane has no room right now gets `503 Service Unavailable` so the client
/// retries it. A batch that cannot fit the empty lane is still dropped.
async fn submit_background_batch<C, P, H, St>(
    State(state): State<SharedState<C, P, H, St>>,
    body: Bytes,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    // A batch that would fit the empty lane but not the bytes left in it is
    // refused before its signatures are verified. The reading may be stale, so
    // the actor still decides admission for every batch that passes.
    let queued = state.background_bytes.load(Ordering::Relaxed);
    if body.len() <= state.background_capacity
        && body.len() > state.background_capacity.saturating_sub(queued)
    {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    }
    submit_in_lane(state, body, SubmissionLane::Background).await
}

async fn submit_in_lane<C, P, H, St>(
    state: SharedState<C, P, H, St>,
    body: Bytes,
    lane: SubmissionLane,
) -> (StatusCode, String)
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
    St: Strategy,
{
    let batch = match verify_body::<P, H, _>(&state, body, lane).await {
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

    // A background waiter closed without an answer means the actor holds
    // nothing for it, most often because it refused the batch for lack of
    // room, so the client retries the batch.
    match result_rx.await {
        Ok(status) => ok_json(&status),
        Err(_) if lane == SubmissionLane::Background => {
            (StatusCode::SERVICE_UNAVAILABLE, String::new())
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, String::new()),
    }
}

struct VerifiedBatch<H>
where
    H: Hasher,
{
    batch_id: String,
    transactions: Submitted<H>,
    digests: Vec<H::Digest>,
}

async fn verify_body<P, H, St>(
    state: &AppState<impl Digest, P, H, St>,
    body: Bytes,
    lane: SubmissionLane,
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

    // At most one background request can be ahead of a new foreground
    // request in the queue for permits.
    //
    //   Background -> one waiter --+
    //                              +-> verification permits -> pool
    //   Foreground ----------------+
    let waiting = match lane {
        SubmissionLane::Background => Some(state.background_waiter.lock().await),
        SubmissionLane::Foreground => None,
    };

    // The next background request can queue as soon as this one gets a permit.
    // The job keeps its permit even if the client disconnects.
    let Ok(permit) = state.ingress_permits.clone().acquire_owned().await else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    drop(waiting);

    // Pool threads have an empty tracing context, so capture the caller's span explicitly.
    let parent = tracing::Span::current();
    let max_batch_bytes = state.max_batch_bytes;
    let namespace = state.namespace;
    let work_size = body.len();
    let strategy = state.strategy.clone();
    let job = move || {
        let _permit = permit;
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
        if !verify_transactions::<H, _>(namespace, &transactions, &strategy) {
            return Err(StatusCode::BAD_REQUEST);
        }
        drop(verify);

        let (transactions, digests) = Submitted::verified(transactions);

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

/// Returns the committed account for a hex-encoded address.
/// A missing account returns 404. An unavailable database returns 503.
pub async fn fetch_account(
    State(readers): State<AccountReaderCell>,
    Path(address): Path<String>,
) -> (StatusCode, String) {
    let Some(address) = from_hex(&address).and_then(|bytes| AccountKey::decode(bytes).ok()) else {
        return (StatusCode::BAD_REQUEST, String::new());
    };

    let Some(reader) = readers.get() else {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    };

    match reader.get(address).await {
        Ok(Some(account)) => ok_json(&AccountResponse::from(account)),
        Ok(None) => (StatusCode::NOT_FOUND, String::new()),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, String::new()),
    }
}

#[derive(serde::Serialize)]
struct AccountResponse {
    balance: u64,
    generation: u64,
    steps: [u32; SLOT_COUNT],
}

impl From<Account> for AccountResponse {
    fn from(account: Account) -> Self {
        Self {
            balance: account.balance,
            generation: account.signing.generation,
            steps: account.signing.slots.map(|head| head.step),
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
        AppState, AtomicUsize, MAX_CONCURRENT_INGRESS, Semaphore, router,
    };
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode, header},
    };
    use commonware_codec::Encode;
    use commonware_cryptography::blake3;
    use commonware_cryptography_blake3::Blake3;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Metrics, Runner as _};
    use constantinople_primitives::{Transaction, epoch::Identity};
    use core::num::NonZeroU64;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tower::ServiceExt;

    const HTTP_TEST_NAMESPACE: &[u8] = b"mempool-http-test";

    type TestMessage = Message<blake3::Digest, Identity, Blake3>;

    fn test_router_with_receiver(
        context: impl Metrics,
        max_batch_bytes: usize,
    ) -> (axum::Router, mpsc::Receiver<TestMessage>) {
        let (app, receiver, _) =
            test_router_with_background(context, max_batch_bytes, usize::MAX, 0);
        (app, receiver)
    }

    fn test_router_with_background(
        _context: impl Metrics,
        max_batch_bytes: usize,
        background_capacity: usize,
        background_bytes: usize,
    ) -> (axum::Router, mpsc::Receiver<TestMessage>, Arc<Semaphore>) {
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_INGRESS));
        let (sender, receiver) = mpsc::channel(1);
        let state = Arc::new(AppState {
            mailbox: super::super::mailbox::Mailbox::new(sender),
            namespace: HTTP_TEST_NAMESPACE,
            max_batch_bytes,
            background_capacity,
            background_bytes: Arc::new(AtomicUsize::new(background_bytes)),
            strategy: Sequential,
            account_reader: std::sync::Arc::new(std::sync::OnceLock::new()),
            ingress_permits: permits.clone(),
            background_waiter: tokio::sync::Mutex::new(()),
        });

        (
            router::<blake3::Digest, Identity, Blake3, Sequential>(state),
            receiver,
            permits,
        )
    }

    fn test_router(context: impl Metrics, max_batch_bytes: usize) -> axum::Router {
        test_router_with_receiver(context, max_batch_bytes).0
    }

    fn signed_body(count: usize) -> bytes::Bytes {
        let signer = constantinople_primitives::fixtures::wallet(1);
        let recipient = constantinople_primitives::fixtures::wallet(2).public_key();
        let transaction = Transaction::new(
            signer.public_key(),
            recipient,
            NonZeroU64::new(1).expect("non-zero"),
        )
        .seal_and_sign(&signer, HTTP_TEST_NAMESPACE, &mut Blake3::default())
        .unwrap();
        vec![transaction; count].encode()
    }

    #[test]
    fn single_later_recovery_fits_the_request_count_bound() {
        let wallet = constantinople_primitives::Wallet::restore([27; 32], 1);
        let body = vec![wallet.reset().unwrap()].encode();
        assert_eq!(body.len(), 467);
        assert_eq!(super::max_transaction_count(body.len()), Some(1));

        // A regular payment is the smallest frame with eight independent slots.
        let to = constantinople_primitives::AccountKey::from([70; 32]);
        let payment = vec![wallet.sign_reserved(0, to, NonZeroU64::MIN).unwrap()].encode();
        assert_eq!(payment.len(), 357);
        assert_eq!(super::max_transaction_count(payment.len()), Some(1));
        assert_eq!(super::max_transaction_count(payment.len() - 1), None);
    }

    #[test]
    fn verified_transaction_does_not_retain_request_body() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let (app, mut receiver) = test_router_with_receiver(context, 4 * 1024 * 1024);
            let body: Arc<[u8]> = signed_body(128).as_ref().into();
            let owner = Arc::downgrade(&body);
            let request = Request::builder()
                .method("POST")
                .uri("/transactions")
                .body(Body::from(bytes::Bytes::from_owner(body)))
                .expect("request should build");
            let request_task =
                tokio::spawn(
                    async move { app.oneshot(request).await.expect("router should respond") },
                );

            let Message::Submit {
                transactions,
                result,
                ..
            } = receiver.recv().await.expect("submission should arrive")
            else {
                panic!("expected submission");
            };

            // A surviving transaction must not retain the rest of its submission.
            let mut transactions = transactions.into_values();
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
            assert_eq!(
                transaction.value().sender(),
                constantinople_primitives::fixtures::wallet(1).public_key()
            );
        });
    }

    #[test]
    fn router_accepts_requests_above_axum_default_limit() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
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
        commonware_runtime::tokio::Runner::default().start(|context| async move {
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
    fn foreground_waits_behind_only_the_next_background_request() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            // Queue two background requests and a foreground request while verification is busy.
            let (app, mut receiver, permits) =
                test_router_with_background(context, 4 * 1024 * 1024, usize::MAX, 0);
            let busy = permits.acquire().await.unwrap();
            let body = signed_body(1);
            let submit = |path: &'static str| {
                app.clone()
                    .oneshot(Request::post(path).body(Body::from(body.clone())).unwrap())
            };
            let mut first = std::pin::pin!(submit("/transactions/background"));
            let mut second = std::pin::pin!(submit("/transactions/background"));
            let mut user = std::pin::pin!(submit("/transactions"));
            for request in [&mut first, &mut second, &mut user] {
                assert!(futures::poll!(request.as_mut()).is_pending());
            }
            assert!(receiver.try_recv().is_err());

            // The shared permit changes hands in this order.
            //
            //   First background -> Foreground -> Second background
            drop(busy);
            for (mut request, expected) in [
                (first, SubmissionLane::Background),
                (user, SubmissionLane::Foreground),
                (second, SubmissionLane::Background),
            ] {
                assert!(futures::poll!(request.as_mut()).is_pending());
                let Ok(Message::Submit { lane, result, .. }) = receiver.try_recv() else {
                    panic!("expected a {expected:?} submission");
                };
                assert_eq!(lane, expected);
                result
                    .unwrap()
                    .send(TxStatus::Finalized { height: 7 })
                    .unwrap();
                assert_eq!(request.await.unwrap().status(), StatusCode::OK);
            }
        });
    }

    #[test]
    fn background_endpoint_routes_blocking_submission() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let (app, mut receiver) = test_router_with_receiver(context, 4 * 1024 * 1024);
            let request = Request::builder()
                .method("POST")
                .uri("/transactions/background")
                .body(Body::from(signed_body(1)))
                .expect("request should build");
            let request_task =
                tokio::spawn(
                    async move { app.oneshot(request).await.expect("router should respond") },
                );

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
    fn unanswered_submission_status_depends_on_lane() {
        for (uri, expected) in [
            ("/transactions/background", StatusCode::SERVICE_UNAVAILABLE),
            ("/transactions", StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            commonware_runtime::tokio::Runner::default().start(|context| async move {
                let (app, mut receiver) = test_router_with_receiver(context, 4 * 1024 * 1024);
                let request = Request::builder()
                    .method("POST")
                    .uri(uri)
                    .body(Body::from(signed_body(1)))
                    .expect("request should build");
                let request_task = tokio::spawn(async move {
                    app.oneshot(request).await.expect("router should respond")
                });

                // The actor closes a waiter without an answer when it keeps nothing for it.
                let Message::Submit { result, .. } =
                    receiver.recv().await.expect("submission should arrive")
                else {
                    panic!("expected submission");
                };
                drop(result);
                let response = request_task.await.expect("request task should finish");

                assert_eq!(response.status(), expected, "{uri}");
            });
        }
    }

    #[test]
    fn full_background_lane_refuses_before_verification() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let body = signed_body(4);
            let capacity = 2 * body.len();
            let (app, mut receiver, _) = test_router_with_background(
                context,
                4 * 1024 * 1024,
                capacity,
                capacity - body.len() + 1,
            );
            let request = Request::builder()
                .method("POST")
                .uri("/transactions/background")
                .body(Body::from(body))
                .expect("request should build");

            let response = app.oneshot(request).await.expect("router should respond");

            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(
                receiver.try_recv().is_err(),
                "a refused batch must not reach the actor"
            );
        });
    }

    #[test]
    fn batch_larger_than_background_lane_reaches_actor() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let body = signed_body(4);
            let capacity = body.len() - 1;
            let (app, mut receiver, _) =
                test_router_with_background(context, 4 * 1024 * 1024, capacity, capacity);
            let request = Request::builder()
                .method("POST")
                .uri("/transactions/background")
                .body(Body::from(body))
                .expect("request should build");
            let request_task =
                tokio::spawn(
                    async move { app.oneshot(request).await.expect("router should respond") },
                );

            // The actor, not the early check, decides a batch the empty lane cannot hold.
            let Message::Submit { result, .. } =
                receiver.recv().await.expect("submission should arrive")
            else {
                panic!("expected submission");
            };
            result
                .expect("blocking submission should have a waiter")
                .send(TxStatus::Dropped)
                .expect("handler should await the result");
            let response = request_task.await.expect("request task should finish");

            assert_eq!(response.status(), StatusCode::OK);
        });
    }

    #[test]
    fn account_lookup_distinguishes_missing_state_from_a_failed_read() {
        use crate::webserver::AccountReader;
        use axum::extract::{Path, State};
        use constantinople_primitives::{Account, AccountKey};
        use futures::future::BoxFuture;

        struct Reader(Result<Option<Account>, &'static str>);

        impl AccountReader for Reader {
            fn get(&self, _: AccountKey) -> BoxFuture<'_, Result<Option<Account>, axum::BoxError>> {
                Box::pin(std::future::ready(self.0.map_err(Into::into)))
            }
        }

        commonware_runtime::tokio::Runner::default().start(|_| async move {
            let key = constantinople_primitives::fixtures::wallet(1).public_key();
            let path = commonware_formatting::hex(&key.encode());
            assert_eq!(path.len(), 64);
            let cell = Arc::new(std::sync::OnceLock::new());
            let (status, _) = super::fetch_account(State(cell), Path(format!("03{path}"))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            for (result, expected) in [
                (Ok(Some(Account::default())), StatusCode::OK),
                (Ok(None), StatusCode::NOT_FOUND),
                (Err("database closed"), StatusCode::SERVICE_UNAVAILABLE),
            ] {
                let reader: Arc<dyn AccountReader> = Arc::new(Reader(result));
                let cell = Arc::new(std::sync::OnceLock::from(reader));
                let (status, _) = super::fetch_account(State(cell), Path(path.clone())).await;
                assert_eq!(status, expected);
            }
        });
    }

    #[test]
    fn router_allows_explorer_account_preflight() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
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
}
