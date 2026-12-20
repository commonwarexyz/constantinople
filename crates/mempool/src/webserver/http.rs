//! HTTP handlers for the mempool webserver.

pub(super) use super::admission::Admitter;
use super::{
    Mailbox,
    actor::{AccountReaderCell, IngestStatus},
    admission::{MAC_TRANSACTION_BYTES, MAX_BATCH_LENGTH_PREFIX_BYTES},
    mac::Authorizer,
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
use constantinople_auth::{Submission, local};
use constantinople_primitives::{
    Account, SLOT_COUNT, SignedTransaction, TransactionPublicKey, TransactionSignature,
    VerifiedTransaction, approval::MIN_RESERVATION, verify_transactions,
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

/// Minimum bytes needed to encode the batch-length prefix.
const MIN_BATCH_LENGTH_PREFIX_BYTES: usize = 1;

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
    pub admitter: Option<Arc<Admitter>>,
    pub authorizer: Option<Authorizer<H>>,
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
    let max_submission_bytes = state
        .admitter
        .as_ref()
        .map_or(max_request_bytes, |admitter| {
            admitter.max_submission_bytes(state.max_batch_bytes)
        });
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
        .route(
            "/submissions",
            post(submit_tagged_batch::<C, P, H, St>)
                .layer(DefaultBodyLimit::max(max_submission_bytes)),
        )
        .route(
            "/submissions/background",
            post(submit_tagged_background_batch::<C, P, H, St>)
                .layer(DefaultBodyLimit::max(max_submission_bytes)),
        )
        .route(
            "/enroll",
            post(enroll::<C, P, H, St>).layer(DefaultBodyLimit::max(
                MAX_BATCH_LENGTH_PREFIX_BYTES + local::MAX_ENROLL * local::Request::SIZE,
            )),
        )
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
    let batch = match verify_body::<P, H, _>(&state, body).await {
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
    if background_would_wait(&state, body.len()) {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    }
    submit_in_lane(state, body, SubmissionLane::Background).await
}

fn background_would_wait<C: Digest, P: PublicKey, H: Hasher, St: Strategy>(
    state: &AppState<C, P, H, St>,
    transaction_bytes: usize,
) -> bool {
    let queued = state.background_bytes.load(Ordering::Relaxed);
    transaction_bytes <= state.background_capacity
        && transaction_bytes > state.background_capacity.saturating_sub(queued)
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
    let batch = match verify_body::<P, H, _>(&state, body).await {
        Ok(batch) => batch,
        Err(status) => return (status, String::new()),
    };
    submit_verified_in_lane(&state, batch, lane, None).await
}

async fn submit_verified_in_lane<C: Digest, P: PublicKey, H: Hasher, St: Strategy>(
    state: &AppState<C, P, H, St>,
    batch: VerifiedBatch<H>,
    lane: SubmissionLane,
    started: Option<std::time::Instant>,
) -> (StatusCode, String) {
    let timing = started.zip(state.admitter.as_ref());
    let (notify, accepted) = timing.map(|_| oneshot::channel()).unzip();
    let Some(result_rx) = state.mailbox.try_submit_with_receipt(
        lane,
        batch.batch_id,
        batch.digests,
        batch.transactions,
        notify,
    ) else {
        if let Some((_, a)) = timing {
            a.timings.mailbox_full.inc();
        }
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    };
    let pooled = if let (Some((start, a)), Some(accepted)) = (timing, accepted) {
        if matches!(accepted.await, Ok(IngestStatus::Accepted)) {
            a.timings.to_pool.observe(start.elapsed().as_secs_f64());
            Some((std::time::Instant::now(), a))
        } else {
            a.timings.pool_refused.inc();
            None
        }
    } else {
        None
    };

    // A background waiter closed without an answer means the actor holds
    // nothing for it, most often because it refused the batch for lack of
    // room, so the client retries the batch.
    match result_rx.await {
        Ok(status) => {
            if let Some((at, a)) = pooled
                && matches!(&status, super::actor::TxStatus::Finalized { .. })
            {
                a.timings.to_finality.observe(at.elapsed().as_secs_f64());
            }
            ok_json(&status)
        }
        Err(_) if lane == SubmissionLane::Background => {
            (StatusCode::SERVICE_UNAVAILABLE, String::new())
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, String::new()),
    }
}

/// Issue local credentials directly to wallets.
async fn enroll<C: Digest, P: PublicKey, H: Hasher, St: Strategy>(
    State(state): State<SharedState<C, P, H, St>>,
    body: Bytes,
) -> Result<Bytes, StatusCode> {
    let admitter = state.admitter.clone().ok_or(StatusCode::NOT_FOUND)?;
    admitter.enroll(body, &state.strategy).await
}

async fn submit_tagged_batch<C: Digest, P: PublicKey, H: Hasher, St: Strategy>(
    State(state): State<SharedState<C, P, H, St>>,
    body: Bytes,
) -> (StatusCode, String) {
    submit_tagged_in_lane(&state, body, SubmissionLane::Foreground).await
}

async fn submit_tagged_background_batch<C: Digest, P: PublicKey, H: Hasher, St: Strategy>(
    State(state): State<SharedState<C, P, H, St>>,
    body: Bytes,
) -> (StatusCode, String) {
    submit_tagged_in_lane(&state, body, SubmissionLane::Background).await
}

async fn submit_tagged_in_lane<C: Digest, P: PublicKey, H: Hasher, St: Strategy>(
    state: &AppState<C, P, H, St>,
    body: Bytes,
    lane: SubmissionLane,
) -> (StatusCode, String) {
    let started = std::time::Instant::now();
    match admit_body(state, body, lane).await {
        Ok(batch) => submit_verified_in_lane(state, batch, lane, Some(started)).await,
        Err(status) => (status, String::new()),
    }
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

async fn admit_body<C: Digest, P: PublicKey, H: Hasher, St: Strategy>(
    state: &AppState<C, P, H, St>,
    body: Bytes,
    lane: SubmissionLane,
) -> Result<VerifiedBatch<H>, StatusCode> {
    let admitter = state.admitter.clone().ok_or(StatusCode::NOT_FOUND)?;
    let authorizer = state
        .authorizer
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let (count, local) = admitter.submission_header(&body, state.max_batch_bytes)?;
    // Partial reports can add bytes. Every batch pays at least the
    // all-approval proof, whose size is already known before fanout.
    let transaction_bytes = count * MAC_TRANSACTION_BYTES + MIN_RESERVATION;
    let timing = &state
        .admitter
        .as_ref()
        .expect("admitter checked above")
        .timings;
    if lane == SubmissionLane::Background && background_would_wait(state, transaction_bytes) {
        timing.precheck_full.inc();
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let slot = if local {
        Some(admitter.reserve_local().await?)
    } else {
        None
    };
    let waiting = std::time::Instant::now();
    let permit = state
        .ingress_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let strategy = state.strategy.clone();
    let parent = tracing::Span::current();
    timing.ingress_wait.observe(waiting.elapsed().as_secs_f64());
    let now = std::time::Instant::now();
    let (admitted_tx, admitted_rx) = oneshot::channel();
    drop(state.strategy.spawn(body.len(), move |_| {
        let _permit = permit;
        let job = || {
            let batch_id = H::hash(&[body.as_ref()]).to_string();
            let decode = info_span!(
                parent: &parent,
                "mempool.ingress.decode",
                bytes = body.len().traced(),
                txs = count.traced(),
            )
            .entered();
            let cfg = (RangeCfg::new(count..=count), ((), admitter.validators()));
            let submissions =
                Vec::<Submission<SignedTransaction<H>>>::decode_cfg(Copying(body.as_ref()), &cfg)
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
            drop(decode);

            let _admit = info_span!(
                parent: &parent,
                "mempool.ingress.admit",
                txs = count.traced(),
                bytes = transaction_bytes.traced(),
            )
            .entered();
            let admitted = admitter.admit_all(submissions, slot, &strategy)?;
            Ok::<_, StatusCode>((batch_id, admitted))
        };
        let _ = admitted_tx.send(job());
    }));
    let (batch_id, admitted) = admitted_rx
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)??;
    timing.authenticate.observe(now.elapsed().as_secs_f64());
    if let Some(receipt) = admitted.receipt {
        let start = std::time::Instant::now();
        let granted = receipt.await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        timing.receipt.observe(start.elapsed().as_secs_f64());
        if !granted {
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    let transactions = authorizer
        .authorize(admitted.transactions)
        .await
        .inspect_err(|status| {
            if *status == StatusCode::SERVICE_UNAVAILABLE {
                timing.authorization_unavailable.inc();
            }
        })?;
    if transactions.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let digests = transactions
        .iter()
        .map(|transaction| *transaction.message_digest())
        .collect();
    Ok(VerifiedBatch {
        batch_id,
        transactions,
        digests,
    })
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

/// Returns the committed account for a hex-encoded public key.
/// A missing account returns 404. An unavailable database returns 503.
pub async fn fetch_account(
    State(readers): State<AccountReaderCell>,
    Path(public_key): Path<String>,
) -> (StatusCode, String) {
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

    let Some(reader) = readers.get() else {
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
            Admission, LocalAdmission, TxStatus,
            mailbox::{Message, SubmissionLane},
            max_submission_request_bytes,
        },
        Admitter, AppState, AtomicUsize, Authorizer, MAC_TRANSACTION_BYTES, MAX_CONCURRENT_INGRESS,
        MIN_RESERVATION, Semaphore, router,
    };
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode, header},
    };
    use commonware_codec::{Decode, Encode, FixedSize, RangeCfg};
    use commonware_cryptography::blake3;
    use commonware_cryptography_blake3::Blake3;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Metrics, Runner as _, Supervisor as _,
        buffer::paged::CacheRef,
        mocks::{DelayedSyncContext, PendingSyncs, next_pending_sync},
        tokio as runtime,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, Participant, test_rng};
    use constantinople_auth::{
        PrivateKey, Submission, Tags, VerdictsConfig, approval::MAX_BATCH, local,
    };
    use constantinople_primitives::{
        AccountKey, Sealable, SignedTransaction, TRANSACTION_NAMESPACE, Transaction,
        TransactionPublicKey, epoch::Identity,
    };
    use core::num::NonZeroU64;
    use std::sync::Arc;
    use tokio::{
        sync::mpsc,
        time::{Duration, timeout},
    };
    use tower::ServiceExt;

    const HTTP_TEST_NAMESPACE: &[u8] = b"mempool-http-test";

    type TestMessage = Message<blake3::Digest, Identity, Blake3>;

    fn test_router_with_receiver(
        context: impl Metrics,
        max_batch_bytes: usize,
    ) -> (axum::Router, mpsc::Receiver<TestMessage>) {
        test_router_with_background(context, max_batch_bytes, usize::MAX, 0)
    }

    fn test_router_with_background(
        context: impl Metrics,
        max_batch_bytes: usize,
        background_capacity: usize,
        background_bytes: usize,
    ) -> (axum::Router, mpsc::Receiver<TestMessage>) {
        configured_router(
            &context,
            max_batch_bytes,
            background_capacity,
            background_bytes,
            None,
            None,
        )
    }

    fn configured_router(
        context: &impl Metrics,
        max_batch_bytes: usize,
        background_capacity: usize,
        background_bytes: usize,
        admission: Option<Admission>,
        authorizer: Option<Authorizer<Blake3>>,
    ) -> (axum::Router, mpsc::Receiver<TestMessage>) {
        let (sender, receiver) = mpsc::channel(1);
        let state = Arc::new(AppState {
            mailbox: super::super::mailbox::Mailbox::new(sender),
            namespace: HTTP_TEST_NAMESPACE,
            max_batch_bytes,
            background_capacity,
            background_bytes: Arc::new(AtomicUsize::new(background_bytes)),
            strategy: Sequential,
            account_reader: std::sync::Arc::new(std::sync::OnceLock::new()),
            ingress_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_INGRESS)),
            admitter: admission.map(|a| Admitter::new(a, context)),
            authorizer,
        });

        (
            router::<blake3::Digest, Identity, Blake3, Sequential>(state),
            receiver,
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

    const VALIDATOR: u32 = 2;
    const VALIDATORS: u32 = 50;
    const SUBMISSIONS: &str = "/submissions";
    const BACKGROUND: &str = "/submissions/background";
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    type Envelope = Submission<SignedTransaction<Blake3>>;

    fn validator_secret(index: u32) -> PrivateKey {
        PrivateKey::from([100 + index as u8; 32])
    }

    fn admission() -> Admission {
        Admission {
            validator: Participant::new(VALIDATOR),
            validators: VALIDATORS,
            secret: validator_secret(VALIDATOR),
            key_cache_size: NZUsize!(2),
            mac_enabled: true,
            local_mac: None,
        }
    }

    fn mac_transaction(sender: TransactionPublicKey, nonce: u64) -> SignedTransaction<Blake3> {
        let recipient = constantinople_primitives::fixtures::wallet(2).public_key();
        let transaction = Transaction::mac(
            sender,
            AccountKey::from_public_key(&recipient),
            NonZeroU64::new(1).unwrap(),
            nonce,
        );
        SignedTransaction::new_mac(transaction.seal(&mut Blake3::default()))
    }

    fn original_submission(seed: u8, proposer: u32) -> Envelope {
        let sender = PrivateKey::from([seed; 32]);
        let transaction = mac_transaction(TransactionPublicKey::x25519(sender.public_key()), 0);
        let keys = (0..VALIDATORS)
            .map(|index| {
                sender
                    .with_validator(TRANSACTION_NAMESPACE, &validator_secret(index).public_key())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let digest = *transaction.message_digest();
        Submission::new(
            &keys,
            Participant::new(proposer),
            transaction,
            digest.as_ref(),
        )
    }

    fn local_nodes() -> Vec<Arc<local::Node>> {
        let roster = (0..VALIDATORS)
            .map(|i| ([i as u8; 32], validator_secret(i).public_key()))
            .collect::<Vec<_>>();
        let network = local::Network::new(&roster).unwrap();
        local::NodeKeys::generate(&mut test_rng())
            .into_iter()
            .enumerate()
            .map(|(i, keys)| Arc::new(local::Node::new(network, Participant::new(i as u32), keys)))
            .collect()
    }

    fn local_submission(
        nodes: &[Arc<local::Node>],
        seed: u8,
        faults: usize,
        nonce: u64,
        designation: u32,
    ) -> Envelope {
        let secret = PrivateKey::from([seed; 32]);
        let user = secret.public_key();
        let me = Participant::new(VALIDATOR);
        let network = nodes[0].network();
        let credentials = nodes
            .iter()
            .enumerate()
            .map(|(i, node)| {
                let key = secret
                    .with_validator(
                        TRANSACTION_NAMESPACE,
                        &validator_secret(i as u32).public_key(),
                    )
                    .unwrap();
                let proposer = if i < faults {
                    Participant::new(VALIDATOR + 1)
                } else {
                    me
                };
                let request = local::Request::new(network, node.me(), proposer, user, &key);
                request
                    .open(
                        network,
                        node.me(),
                        &key,
                        &node.issue(&request, &key).unwrap(),
                    )
                    .unwrap()
            })
            .collect();
        let wallet = local::Wallet::new(network, me, user, credentials);
        let transaction = mac_transaction(
            TransactionPublicKey::local_mac(user, Participant::new(designation)),
            nonce,
        );
        let message = transaction.value().encode();
        let digest = *transaction.message_digest();
        let key = secret
            .with_validator(
                TRANSACTION_NAMESPACE,
                &validator_secret(VALIDATOR).public_key(),
            )
            .unwrap();
        wallet.submit(&key, transaction, &message, digest.as_ref())
    }

    async fn local_router(
        context: &runtime::Context,
        nodes: &[Arc<local::Node>],
        authorizer: Authorizer<Blake3>,
    ) -> (axum::Router, mpsc::Receiver<TestMessage>, PendingSyncs) {
        let pending = PendingSyncs::default();
        pending.unblock();
        let writer = DelayedSyncContext {
            inner: context.child("writer"),
            pending: pending.clone(),
        };
        let log = local::store::AdmissionLog::init(
            writer.child("log"),
            VerdictsConfig {
                partition: "http_admission".into(),
                items_per_blob: NZU64!(64),
                page_cache: CacheRef::new(NZU16!(128), NZUsize!(16)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        )
        .await
        .unwrap();
        let config = Admission {
            local_mac: Some(LocalAdmission::new(
                writer,
                nodes[VALIDATOR as usize].clone(),
                log,
            )),
            ..admission()
        };
        let (app, receiver) = configured_router(
            context,
            MIN_RESERVATION + 2 * MAC_TRANSACTION_BYTES,
            usize::MAX,
            0,
            Some(config),
            Some(authorizer),
        );
        (app, receiver, pending)
    }

    async fn response(app: axum::Router, uri: &str, body: Body) -> axum::response::Response {
        let request = Request::post(uri).body(body).unwrap();
        timeout(TEST_TIMEOUT, app.oneshot(request))
            .await
            .unwrap()
            .unwrap()
    }

    async fn post(app: axum::Router, uri: &str, body: bytes::Bytes) -> StatusCode {
        response(app, uri, Body::from(body)).await.status()
    }

    fn allow(
        rows: Vec<(SignedTransaction<Blake3>, Tags)>,
    ) -> Result<Vec<SignedTransaction<Blake3>>, StatusCode> {
        Ok(rows
            .into_iter()
            .map(|(transaction, _)| transaction)
            .collect())
    }

    async fn expect_submit(
        receiver: &mut mpsc::Receiver<TestMessage>,
        lane: SubmissionLane,
        expected: &[Envelope],
    ) {
        let Some(Message::Submit {
            transactions,
            digests,
            result,
            lane: actual_lane,
            ingest_result: Some(accepted),
            ..
        }) = timeout(TEST_TIMEOUT, receiver.recv()).await.unwrap()
        else {
            panic!("expected a blocking submission");
        };
        accepted.send(super::IngestStatus::Accepted).unwrap();
        assert_eq!(actual_lane, lane);
        assert_eq!(transactions.len(), expected.len());
        for ((transaction, digest), envelope) in transactions.iter().zip(digests).zip(expected) {
            assert_eq!(transaction, &envelope.transaction);
            assert_eq!(digest, *transaction.message_digest());
        }
        result
            .unwrap()
            .send(TxStatus::Finalized { height: 7 })
            .unwrap();
    }

    #[test]
    fn original_mac_routes_authorized_rows_and_refuses_invalid_envelopes() {
        runtime::Runner::default().start(|context| async move {
            let expected = original_submission(1, VALIDATOR);
            let second = original_submission(2, VALIDATOR);
            let third = original_submission(3, VALIDATOR);
            let tagged = [expected.clone(), second, third];
            let expected_tags = tagged.clone().map(|envelope| envelope.authenticator);
            let authorizer = Authorizer::for_test(move |rows| {
                assert_eq!(
                    rows.iter().map(|(_, tag)| tag).collect::<Vec<_>>(),
                    expected_tags.iter().collect::<Vec<_>>()
                );
                allow(rows)
            });
            let (app, mut receiver) = configured_router(
                &context,
                MIN_RESERVATION + 3 * MAC_TRANSACTION_BYTES,
                MIN_RESERVATION + 3 * MAC_TRANSACTION_BYTES,
                0,
                Some(admission()),
                Some(authorizer),
            );
            let wrong = original_submission(1, VALIDATOR + 1);
            let mut renamed = wrong.clone();
            renamed.proposer = Participant::new(VALIDATOR);
            let mut tampered = expected.clone();
            tampered.mac = original_submission(2, VALIDATOR).mac;
            for invalid in [wrong, renamed, tampered] {
                assert_eq!(
                    post(
                        app.clone(),
                        SUBMISSIONS,
                        vec![expected.clone(), invalid].encode()
                    )
                    .await,
                    StatusCode::BAD_REQUEST,
                );
            }
            assert!(receiver.try_recv().is_err());
            for (path, lane) in [
                (SUBMISSIONS, SubmissionLane::Foreground),
                (BACKGROUND, SubmissionLane::Background),
            ] {
                let request = tokio::spawn(post(app.clone(), path, tagged.to_vec().encode()));
                expect_submit(&mut receiver, lane, &tagged).await;
                assert_eq!(request.await.unwrap(), StatusCode::OK);
            }
        });
    }

    #[test]
    fn mac_requests_bound_chunked_bytes_rows_and_background_budget() {
        runtime::Runner::default().start(|context| async move {
            let budget = MIN_RESERVATION + MAC_TRANSACTION_BYTES * 2;
            let body = vec![original_submission(1, VALIDATOR); 2].encode();
            let (too_small, mut unused) = configured_router(
                &context.child("small"),
                budget - 1,
                usize::MAX,
                0,
                Some(admission()),
                Some(Authorizer::for_test(|_| panic!("proof cannot fit"))),
            );
            assert_eq!(
                post(too_small, BACKGROUND, body).await,
                StatusCode::PAYLOAD_TOO_LARGE
            );
            assert!(unused.try_recv().is_err());
            let local_max = max_submission_request_bytes(budget, VALIDATORS, true);
            let original_max = max_submission_request_bytes(budget, VALIDATORS, false);
            assert!(local_max > original_max);
            assert_eq!(
                max_submission_request_bytes(usize::MAX, VALIDATORS, true),
                max_submission_request_bytes(
                    MIN_RESERVATION + MAX_BATCH * MAC_TRANSACTION_BYTES,
                    VALIDATORS,
                    true
                ),
            );
            let (app, mut receiver) = configured_router(
                &context,
                budget,
                budget,
                1,
                Some(admission()),
                Some(Authorizer::for_test(|_| {
                    panic!("requests must be refused before authorization");
                })),
            );
            let chunks = [vec![0; original_max / 2], vec![0; original_max / 2 + 2]]
                .map(Ok::<_, std::io::Error>);
            assert_eq!(
                response(
                    app.clone(),
                    SUBMISSIONS,
                    Body::from_stream(futures::stream::iter(chunks))
                )
                .await
                .status(),
                StatusCode::PAYLOAD_TOO_LARGE,
            );
            let submission = original_submission(1, VALIDATOR);
            let body = vec![submission; 2].encode();
            assert_eq!(
                post(app.clone(), BACKGROUND, body).await,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                post(app, SUBMISSIONS, 3usize.encode()).await,
                StatusCode::PAYLOAD_TOO_LARGE,
            );
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn local_mac_authenticates_every_envelope_before_threshold_screening() {
        runtime::Runner::default().start(|context| async move {
            let nodes = local_nodes();
            let accepted = local_submission(&nodes, 7, 9, 1, VALIDATOR);
            let denied = local_submission(&nodes, 7, 10, 2, VALIDATOR);
            let mut tampered = denied.clone();
            tampered.mac = accepted.mac;
            let wrong = local_submission(&nodes, 7, 10, 3, VALIDATOR + 1);
            let fields = accepted.authenticator.column_fields();
            let authorizer = Authorizer::for_test(move |rows| {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].1, fields);
                assert_eq!(rows[0].1.bits(), local::COLUMN_BITS);
                allow(rows)
            });
            let (app, mut receiver, _) = local_router(&context, &nodes, authorizer).await;
            for batch in [
                vec![wrong],
                vec![tampered.clone()],
                vec![denied.clone(), tampered],
                vec![denied.clone(), original_submission(2, VALIDATOR)],
            ] {
                assert_eq!(
                    post(app.clone(), SUBMISSIONS, batch.encode()).await,
                    StatusCode::BAD_REQUEST
                );
            }
            let body = vec![accepted.clone()].encode();
            let request = tokio::spawn(post(app.clone(), SUBMISSIONS, body.clone()));
            expect_submit(
                &mut receiver,
                SubmissionLane::Foreground,
                std::slice::from_ref(&accepted),
            )
            .await;
            assert_eq!(request.await.unwrap(), StatusCode::OK);
            assert_eq!(
                post(app.clone(), SUBMISSIONS, vec![denied].encode()).await,
                StatusCode::BAD_REQUEST
            );
            let fresh = local_submission(&nodes, 7, 0, 4, VALIDATOR);
            assert_eq!(
                post(app.clone(), SUBMISSIONS, vec![fresh].encode()).await,
                StatusCode::BAD_REQUEST
            );
            let request = tokio::spawn(post(app, SUBMISSIONS, body));
            expect_submit(&mut receiver, SubmissionLane::Foreground, &[accepted]).await;
            assert_eq!(request.await.unwrap(), StatusCode::OK);
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn local_mac_persists_input_order_and_exact_pins_across_restart() {
        let nodes = local_nodes();
        let accepted = local_submission(&nodes, 7, 0, 1, VALIDATOR);
        let denied = local_submission(&nodes, 7, 10, 2, VALIDATOR);
        let denied_first = local_submission(&nodes, 8, 10, 1, VALIDATOR);
        let after_denial = local_submission(&nodes, 8, 0, 2, VALIDATOR);
        let config = runtime::Config::default();
        let directory = config.storage_directory().clone();
        let (nodes, accepted, after_denial) =
            runtime::Runner::new(config).start(|context| async move {
                let (app, mut receiver, pending) = local_router(
                    &context,
                    &nodes,
                    Authorizer::for_test(|_| panic!("denied batch")),
                )
                .await;
                pending.arm();
                let gate = next_pending_sync(&pending);
                let request = tokio::spawn(post(
                    app.clone(),
                    SUBMISSIONS,
                    vec![accepted.clone(), denied].encode(),
                ));
                timeout(TEST_TIMEOUT, gate.blocked).await.unwrap().unwrap();
                assert!(!request.is_finished());
                assert!(receiver.try_recv().is_err());
                request.abort();
                assert!(request.await.unwrap_err().is_cancelled());
                gate.release.send(Ok(())).unwrap();
                assert_eq!(
                    post(
                        app,
                        SUBMISSIONS,
                        vec![denied_first, after_denial.clone()].encode()
                    )
                    .await,
                    StatusCode::BAD_REQUEST,
                );
                (nodes, accepted, after_denial)
            });
        let config = runtime::Config::default().with_storage_directory(directory.clone());
        runtime::Runner::new(config).start(|context| async move {
            let (app, mut receiver, _) =
                local_router(&context, &nodes, Authorizer::for_test(allow)).await;
            let conflicting = local_submission(&nodes, 7, 1, 1, VALIDATOR);
            assert_eq!(conflicting.transaction, accepted.transaction);
            assert_ne!(conflicting.mac, accepted.mac);
            for rejected in [
                conflicting,
                local_submission(&nodes, 7, 0, 3, VALIDATOR),
                after_denial,
            ] {
                assert_eq!(
                    post(app.clone(), SUBMISSIONS, vec![rejected].encode()).await,
                    StatusCode::BAD_REQUEST
                );
            }
            let request = tokio::spawn(post(app, SUBMISSIONS, vec![accepted.clone()].encode()));
            expect_submit(&mut receiver, SubmissionLane::Foreground, &[accepted]).await;
            assert_eq!(request.await.unwrap(), StatusCode::OK);
        });
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn local_mac_egress_waits_for_sync_and_authorizer_failure_keeps_mailbox_empty() {
        runtime::Runner::default().start(|context| async move {
            let nodes = local_nodes();
            let (app, mut receiver, pending) = local_router(
                &context,
                &nodes,
                Authorizer::for_test(|_| Err(StatusCode::CONFLICT)),
            )
            .await;
            let body = vec![local_submission(&nodes, 7, 0, 1, VALIDATOR)].encode();
            pending.arm();
            let gate = next_pending_sync(&pending);
            let request = tokio::spawn(post(app, SUBMISSIONS, body));
            timeout(TEST_TIMEOUT, gate.blocked).await.unwrap().unwrap();
            assert!(!request.is_finished());
            assert!(receiver.try_recv().is_err());
            gate.release.send(Ok(())).unwrap();
            assert_eq!(request.await.unwrap(), StatusCode::CONFLICT);
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn local_mac_storage_failure_prevents_authorization_and_disables_retries() {
        runtime::Runner::default().start(|context| async move {
            let nodes = local_nodes();
            let (app, mut receiver, pending) = local_router(
                &context,
                &nodes,
                Authorizer::for_test(|_| {
                    panic!("authorization requires a durable admission decision");
                }),
            )
            .await;
            let body = vec![local_submission(&nodes, 7, 0, 1, VALIDATOR)].encode();
            pending.arm();
            let gate = next_pending_sync(&pending);
            let request = tokio::spawn(post(app.clone(), SUBMISSIONS, body.clone()));
            timeout(TEST_TIMEOUT, gate.blocked).await.unwrap().unwrap();
            gate.release
                .send(Err(commonware_runtime::Error::Closed))
                .unwrap();
            assert_eq!(request.await.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                post(app, SUBMISSIONS, body).await,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn signed_endpoints_require_wots_and_mac_endpoints_require_tagged_transactions() {
        runtime::Runner::default().start(|context| async move {
            let (app, mut receiver) = configured_router(
                &context,
                MIN_RESERVATION + 4096,
                usize::MAX,
                0,
                Some(admission()),
                Some(Authorizer::for_test(|_| {
                    panic!("authentication must reject a bare MAC");
                })),
            );
            let mac = original_submission(1, VALIDATOR);
            // A large enough body to get past the signature path's length precheck.
            for path in [
                "/transactions",
                "/transactions/ingest",
                "/transactions/background",
            ] {
                assert_eq!(
                    post(app.clone(), path, vec![mac.transaction.clone(); 8].encode()).await,
                    StatusCode::BAD_REQUEST,
                );
            }
            assert_eq!(
                post(app, SUBMISSIONS, signed_body(1)).await,
                StatusCode::BAD_REQUEST
            );
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn enrollment_checks_channel_and_preserves_request_order() {
        runtime::Runner::default().start(|context| async move {
            let nodes = local_nodes();
            let (app, _, _) = local_router(&context, &nodes, Authorizer::for_test(allow)).await;
            let node = &nodes[VALIDATOR as usize];
            let requests = (1..=32u8)
                .map(|seed| {
                    let secret = PrivateKey::from([seed; 32]);
                    let key = secret
                        .with_validator(
                            TRANSACTION_NAMESPACE,
                            &validator_secret(VALIDATOR).public_key(),
                        )
                        .unwrap();
                    let request = local::Request::new(
                        node.network(),
                        node.me(),
                        node.me(),
                        secret.public_key(),
                        &key,
                    );
                    (request, key)
                })
                .collect::<Vec<_>>();
            let body = requests
                .iter()
                .map(|(request, _)| *request)
                .collect::<Vec<_>>()
                .encode();
            let mut invalid = body.to_vec();
            *invalid.last_mut().unwrap() ^= 1;
            for invalid in [
                invalid.into(),
                0usize.encode(),
                body.slice(..body.len() - 1),
            ] {
                assert_eq!(
                    post(app.clone(), "/enroll", invalid).await,
                    StatusCode::BAD_REQUEST
                );
            }
            let too_large = vec![requests[0].0; local::MAX_ENROLL + 1].encode();
            assert_eq!(
                post(app.clone(), "/enroll", too_large).await,
                StatusCode::PAYLOAD_TOO_LARGE
            );
            let response = response(app, "/enroll", Body::from(body)).await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(
                response.into_body(),
                requests.len() * local::Reply::SIZE + 5,
            )
            .await
            .unwrap();
            let replies = Vec::<local::Reply>::decode_cfg(
                body,
                &(RangeCfg::new(requests.len()..=requests.len()), ()),
            )
            .unwrap();
            for ((request, key), reply) in requests.into_iter().zip(replies) {
                assert!(
                    request
                        .open(node.network(), node.me(), &key, &reply)
                        .is_some()
                );
            }
        });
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
            let (app, mut receiver) = test_router_with_background(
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
            let (app, mut receiver) =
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
        use constantinople_primitives::{Account, TransactionPublicKey};
        use futures::future::BoxFuture;

        struct Reader(Result<Option<Account>, &'static str>);

        impl AccountReader for Reader {
            fn get(
                &self,
                _: TransactionPublicKey,
            ) -> BoxFuture<'_, Result<Option<Account>, axum::BoxError>> {
                Box::pin(std::future::ready(self.0.map_err(Into::into)))
            }
        }

        commonware_runtime::tokio::Runner::default().start(|_| async move {
            let key = constantinople_primitives::fixtures::wallet(1).public_key();
            let path = commonware_formatting::hex(&key.encode());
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
