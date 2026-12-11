//! Consensus-following transaction relayer.

use crate::config::{RelayerConfig, RelayerLeaderConfig};
use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, Method, Request, Response, StatusCode, header::CONTENT_TYPE},
    middleware::from_fn_with_state,
    routing::{get, post},
};
use commonware_actor::Feedback;
use commonware_codec::{Decode, DecodeExt, EncodeSize, FixedSize, RangeCfg};
use commonware_consensus::{Reporter, Viewable};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, sha256};
use commonware_cryptography_curve25519::signing as ed25519;
use commonware_formatting::from_hex;
use commonware_http::{
    client::{self, Client, collect_bounded},
    server,
};
use commonware_macros::select;
use commonware_parallel::Strategy;
use commonware_runtime::{
    ListenerOf, Metrics, MonotonicClock, Network, RecvSome, Resolver, Shutdown, SinkOf, Spawner,
    StreamOf,
};
use constantinople_engine::types::EngineActivity;
use constantinople_mempool::webserver::{
    AccountReader, TxStatus,
    admission::{BodyBudget, BodyPermit, admit_body},
};
use constantinople_primitives::{Account, Nonce, SignedTransaction, TransactionPublicKey};
use futures::{StreamExt, stream::FuturesUnordered};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::service::TowerToHyperService;
use rustls_platform_verifier::BuilderVerifierExt as _;
use serde::Serialize;
use std::{
    cmp::Reverse,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot, watch};
use tower_http::{
    catch_panic::CatchPanicLayer,
    cors::{Any, CorsLayer},
};
use tracing::debug;

const MAX_BATCH_LENGTH_PREFIX_BYTES: usize = 5;
const MIN_BATCH_LENGTH_PREFIX_BYTES: usize = 1;
const TARGET_LEADER_HEADER: &str = "x-constantinople-relayer-target-leader";
const LEADER_FANOUT_HEADER: &str = "x-constantinople-relayer-leader-fanout";
const SINGLE_TRANSACTION_FANOUT: usize = 4;
const BATCH_FANOUT: usize = 2;
const LEADER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
// The Explorer allows twelve seconds including upload and decoding. Either
// deadline leaves uncertain delivery to digest reconciliation.
const CLIENT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const LEADER_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Largest leader response body read. Leaders answer with a small JSON status.
const MAX_LEADER_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum open client connections to the relayer.
const MAX_CONNECTIONS: usize = 1024;

/// How long an idle leader connection stays pooled. Leaders close idle
/// connections after 15 s, so a shorter local expiry keeps forwards off
/// connections the leader is about to close.
const LEADER_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Idle connections kept per leader, enough for the concurrent forwards a
/// busy relayer sends one leader.
const LEADER_POOL_MAX_IDLE: usize = 64;

/// Maximum batches admitted to CPU decoding concurrently.
///
/// Batch decoding seal-hashes every transaction on the strategy's pool, which
/// the co-located validator engine also depends on; admitting one batch at a
/// time keeps client bursts from queueing CPU ahead of consensus work. The
/// owned permit moves into the pool job, so a client disconnect cannot
/// release it while the job runs.
const MAX_CONCURRENT_DECODES: usize = 1;

type Activity = EngineActivity<ed25519::VerifyingKey, MinSig>;

#[derive(Clone)]
pub struct Observer {
    current_view: watch::Sender<u64>,
}

#[derive(Clone)]
pub struct ViewClock {
    current_view: watch::Sender<u64>,
}

impl Observer {
    pub fn new() -> (Self, ViewClock) {
        let (current_view, _) = watch::channel(0);
        (
            Self {
                current_view: current_view.clone(),
            },
            ViewClock { current_view },
        )
    }
}

impl Reporter for Observer {
    type Activity = Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let view = activity_view(&activity);
        self.current_view.send_if_modified(|current| {
            if view <= *current {
                return false;
            }
            *current = view;
            true
        });
        Feedback::Ok
    }
}

fn activity_view(activity: &Activity) -> u64 {
    match activity {
        Activity::Notarize(activity) => activity.view().get(),
        Activity::Notarization(activity) | Activity::Certification(activity) => {
            activity.view().get()
        }
        Activity::Nullify(activity) => activity.view().get(),
        Activity::Nullification(activity) => activity.view().get(),
        Activity::Finalize(activity) => activity.view().get(),
        Activity::Finalization(activity) => activity.view().get(),
        Activity::ConflictingNotarize(activity) => activity.view().get(),
        Activity::ConflictingFinalize(activity) => activity.view().get(),
        Activity::NullifyFinalize(activity) => activity.view().get(),
    }
}

#[derive(Clone)]
pub struct ServerConfig<St: Strategy> {
    pub listen: SocketAddr,
    pub relayer: RelayerConfig,
    pub account_reader: Arc<OnceLock<Arc<dyn AccountReader>>>,
    pub view_clock: ViewClock,
    pub strategy: St,
    /// Signed-transaction byte budget derived from the encoded block limit.
    /// Must match the validators' mempool budget so accepted batches fit a proposal.
    pub max_batch_bytes: usize,
    /// TLS settings for `https` leaders. `None` verifies leaders against the
    /// platform's trust store when any leader uses `https`.
    pub leader_tls: Option<Arc<rustls::ClientConfig>>,
}

struct AppState<St: Strategy, E> {
    leaders: Arc<Vec<Leader>>,
    max_batch_bytes: usize,
    account_reader: Arc<OnceLock<Arc<dyn AccountReader>>>,
    view_clock: ViewClock,
    http: Client<E, Full<Bytes>>,
    /// Runs the forwards that outlive a client's request, and times both.
    /// Forwards are children of the relayer, not of a client connection.
    forwards: Arc<E>,
    client_response_timeout: Duration,
    leader_response_timeout: Duration,
    strategy: St,
    decode_permits: Arc<Semaphore>,
    /// Bounds the request bodies held at once, including those held by
    /// forwards that outlive their request.
    body_budget: BodyBudget,
}

impl<St: Strategy, E> Clone for AppState<St, E> {
    fn clone(&self) -> Self {
        Self {
            leaders: self.leaders.clone(),
            max_batch_bytes: self.max_batch_bytes,
            account_reader: self.account_reader.clone(),
            view_clock: self.view_clock.clone(),
            http: self.http.clone(),
            forwards: self.forwards.clone(),
            client_response_timeout: self.client_response_timeout,
            leader_response_timeout: self.leader_response_timeout,
            strategy: self.strategy.clone(),
            decode_permits: self.decode_permits.clone(),
            body_budget: self.body_budget.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct Leader {
    public_key: String,
    sort_key: Vec<u8>,
    url: String,
}

#[derive(Debug)]
enum LeaderResponse {
    Terminal(TxStatus),
    Deterministic(StatusCode),
    Ambiguous,
}

type RelayResponse = (StatusCode, String);

/// Binds the relayer's listener and serves it until the runtime stops.
///
/// Leader connections and forwards run as children of `context`.
///
/// # Panics
///
/// Panics if the listener cannot bind or the server fails.
pub async fn serve<St, E>(context: E, config: ServerConfig<St>)
where
    St: Strategy,
    E: Network + Resolver + Spawner + MonotonicClock + Metrics,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let listener = context
        .bind(config.listen)
        .await
        .expect("failed to bind relayer listener");
    serve_listener(context, listener, config).await;
}

/// Serves the relayer on `listener` until the runtime stops.
///
/// # Panics
///
/// Panics if the server fails.
pub async fn serve_listener<St, E>(context: E, listener: ListenerOf<E>, config: ServerConfig<St>)
where
    St: Strategy,
    E: Network + Resolver + Spawner + MonotonicClock + Metrics,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let leaders = normalize_leaders(config.relayer.leaders);
    let leader_tls = config.leader_tls.or_else(|| {
        leaders
            .iter()
            .any(|leader| leader.url.starts_with("https://"))
            .then(platform_tls_config)
    });
    let http = Client::new(context.child("leaders"), leader_client_config(leader_tls))
        .expect("relayer HTTP client configuration is valid");
    let state = AppState {
        leaders: Arc::new(leaders),
        max_batch_bytes: config.max_batch_bytes,
        account_reader: config.account_reader,
        view_clock: config.view_clock,
        http,
        forwards: Arc::new(context.child("forwards")),
        client_response_timeout: CLIENT_RESPONSE_TIMEOUT,
        leader_response_timeout: LEADER_RESPONSE_TIMEOUT,
        strategy: config.strategy,
        decode_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DECODES)),
        body_budget: BodyBudget::for_max_request(max_request_bytes(config.max_batch_bytes)),
    };
    let server_config = server::Config {
        max_connections: MAX_CONNECTIONS,
        ..server::Config::default()
    };
    server::serve(
        context.child("http"),
        listener,
        server_config,
        TowerToHyperService::new(router(state)),
    )
    .await
    .expect("relayer HTTP server failed");
}

/// Settings for the client that forwards batches to leaders. Without
/// `tls`, `https` leaders are unreachable.
fn leader_client_config(tls: Option<Arc<rustls::ClientConfig>>) -> client::Config {
    client::Config {
        connect_timeout: LEADER_CONNECT_TIMEOUT,
        pool_idle_timeout: LEADER_POOL_IDLE_TIMEOUT,
        max_idle_per_host: LEADER_POOL_MAX_IDLE,
        tls_config: tls,
        ..client::Config::default()
    }
}

/// TLS settings that verify leaders against the platform's trust store.
///
/// # Panics
///
/// Panics if the platform verifier cannot be built.
fn platform_tls_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions are supported")
        .with_platform_verifier()
        .expect("failed to load the platform certificate verifier")
        .with_no_client_auth();
    Arc::new(config)
}

fn router<St, E>(state: AppState<St, E>) -> Router
where
    St: Strategy,
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([CONTENT_TYPE]);

    Router::new()
        .route("/transactions", post(submit_transactions::<St, E>))
        .route("/account/{public_key}", get(account::<St, E>))
        .route("/health", get(health))
        .route("/ready", get(ready::<St, E>))
        .layer(DefaultBodyLimit::max(max_request_bytes(
            state.max_batch_bytes,
        )))
        .layer(from_fn_with_state(state.body_budget.clone(), admit_body))
        .layer(cors)
        // A panic while handling one request fails only that request.
        .layer(CatchPanicLayer::new())
        .with_state(state)
}

async fn submit_transactions<St, E>(
    State(state): State<AppState<St, E>>,
    Extension(admission): Extension<BodyPermit>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String)
where
    St: Strategy,
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    if let Some(target) = requested_target_leader(&headers) {
        if body.len() > max_request_bytes(state.max_batch_bytes) {
            return (StatusCode::PAYLOAD_TOO_LARGE, String::new());
        }
        if requested_leader_fanout(&headers).is_some_and(|fanout| fanout != 1) {
            return (StatusCode::BAD_REQUEST, String::new());
        }
        return submit_to_pinned_leader(&state, body, &target).await;
    }

    // Decoding seal-hashes every transaction, so it runs on the strategy's
    // pool with the owned permit riding in the job to bound concurrent
    // decode CPU. Decoding stays single-threaded because the wire format has
    // no per-transaction framing to split on.
    let Ok(permit) = state.decode_permits.clone().acquire_owned().await else {
        return (StatusCode::INTERNAL_SERVER_ERROR, String::new());
    };
    let max_batch_bytes = state.max_batch_bytes;
    let work_size = body.len();
    let decoded = state
        .strategy
        .spawn(work_size, move |_: St| {
            let _permit = permit;
            decode_batch(&body, max_batch_bytes).map(|transactions| (body, transactions))
        })
        .await;
    let (body, transactions) = match decoded {
        Ok(decoded) => decoded,
        Err(status) => return (status, String::new()),
    };

    let fanout = if transactions == 1 {
        SINGLE_TRANSACTION_FANOUT
    } else {
        BATCH_FANOUT
    };
    submit_to_public_leaders(&state, admission, body, fanout).await
}

async fn submit_to_pinned_leader<St, E>(
    state: &AppState<St, E>,
    body: Bytes,
    target: &str,
) -> (StatusCode, String)
where
    St: Strategy,
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let Some(leader) = leader_by_id(&state.leaders, target).cloned() else {
        return (StatusCode::BAD_REQUEST, String::new());
    };
    submit_background_to_leader(&state.http, &leader, body).await
}

async fn submit_to_public_leaders<St, E>(
    state: &AppState<St, E>,
    admission: BodyPermit,
    body: Bytes,
    fanout: usize,
) -> RelayResponse
where
    St: Strategy,
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    if state.leaders.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    }

    let view = *state.view_clock.current_view.borrow();
    let targets = next_leaders(&state.leaders, view, fanout);
    let http = state.http.clone();
    let leader_response_timeout = state.leader_response_timeout;
    let (response_tx, response_rx) = oneshot::channel();

    // The forward owns the request, so it continues after the client stops
    // waiting or disconnects. It keeps the body's reservation until it ends.
    drop(state.forwards.child("forward").spawn(move |context| {
        forward_to_targets(
            admission,
            context,
            http,
            targets,
            body,
            leader_response_timeout,
            response_tx,
        )
    }));

    select! {
        response = response_rx => {
            response.unwrap_or_else(|_| (StatusCode::ACCEPTED, String::new()))
        },
        _ = state.forwards.sleep(state.client_response_timeout) => {
            (StatusCode::ACCEPTED, String::new())
        },
    }
}

async fn forward_to_targets<E>(
    _admission: BodyPermit,
    context: E,
    http: Client<E, Full<Bytes>>,
    targets: Vec<Leader>,
    body: Bytes,
    leader_response_timeout: Duration,
    response_tx: oneshot::Sender<RelayResponse>,
) where
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let target_count = targets.len();
    let mut sends = targets
        .into_iter()
        .map(|leader| {
            let http = http.clone();
            let body = body.clone();
            let context = &context;
            async move {
                select! {
                    response = forward_to_leader(&http, &leader, body) => response,
                    _ = context.sleep(leader_response_timeout) => LeaderResponse::Ambiguous,
                }
            }
        })
        .collect::<FuturesUnordered<_>>();
    let mut response_tx = Some(response_tx);
    let mut partial: Option<(u64, Reverse<u64>, u64)> = None;
    let mut rejection = None;
    let mut rejected = 0;
    let mut dropped = 0;

    while let Some(result) = sends.next().await {
        match result {
            LeaderResponse::Terminal(status @ TxStatus::Finalized { .. }) => {
                send_once(&mut response_tx, status_response(status));
            }
            LeaderResponse::Terminal(TxStatus::PartiallyFinalized {
                height,
                included,
                filtered,
            }) => {
                let candidate = (included, Reverse(filtered), height);
                partial = Some(partial.map_or(candidate, |current| current.max(candidate)));
            }
            LeaderResponse::Terminal(TxStatus::Dropped) => dropped += 1,
            LeaderResponse::Deterministic(status) => {
                rejection = Some(status);
                rejected += 1;
            }
            LeaderResponse::Ambiguous => {}
        }
    }

    // One leader's rejection cannot rule out acceptance by another copy.
    let response = match (partial, rejection) {
        (Some((included, Reverse(filtered), height)), _) => {
            status_response(TxStatus::PartiallyFinalized {
                height,
                included,
                filtered,
            })
        }
        (None, Some(status)) if rejected == target_count => (status, String::new()),
        _ if dropped == target_count => status_response(TxStatus::Dropped),
        _ => (StatusCode::ACCEPTED, String::new()),
    };
    send_once(&mut response_tx, response);
}

fn send_once(sender: &mut Option<oneshot::Sender<RelayResponse>>, response: RelayResponse) {
    if let Some(sender) = sender.take() {
        let _ = sender.send(response);
    }
}

fn status_response(status: TxStatus) -> RelayResponse {
    serde_json::to_string(&status).map_or_else(
        |_| (StatusCode::INTERNAL_SERVER_ERROR, String::new()),
        |body| (StatusCode::OK, body),
    )
}

async fn account<St: Strategy, E>(
    State(state): State<AppState<St, E>>,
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

    let Some(reader) = state.account_reader.get() else {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    };
    let account = match reader.get(public_key).await {
        Ok(Some(account)) => account,
        Ok(None) => return (StatusCode::NOT_FOUND, String::new()),
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, String::new()),
    };

    (
        StatusCode::OK,
        serde_json::to_string(&AccountResponse::from(account))
            .expect("account serialization cannot fail"),
    )
}

#[derive(Serialize)]
struct AccountResponse {
    balance: u64,
    nonce: NonceResponse,
}

#[derive(Serialize)]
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

async fn health() -> StatusCode {
    StatusCode::OK
}

async fn ready<St: Strategy, E>(State(state): State<AppState<St, E>>) -> StatusCode {
    if state.leaders.is_empty() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    StatusCode::OK
}

/// Posts `body` to `path` on `leader` and returns the response once its
/// headers arrive.
async fn post_to_leader<E>(
    http: &Client<E, Full<Bytes>>,
    leader: &Leader,
    path: &str,
    body: Bytes,
) -> Result<Response<Incoming>, ()>
where
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let request = Request::post(format!("{}{path}", leader.url))
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(Full::new(body))
        .map_err(|_| ())?;
    http.request(request).await.map_err(|_| ())
}

/// Reads a leader response body, bounded by [`MAX_LEADER_RESPONSE_BYTES`].
async fn leader_body(response: Response<Incoming>) -> Result<Bytes, ()> {
    collect_bounded(response.into_body(), MAX_LEADER_RESPONSE_BYTES)
        .await
        .map_err(|_| ())
}

async fn forward_to_leader<E>(
    http: &Client<E, Full<Bytes>>,
    leader: &Leader,
    body: Bytes,
) -> LeaderResponse
where
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let Ok(response) = post_to_leader(http, leader, "/transactions", body).await else {
        debug!(leader = %leader.public_key, "relayer forward transient failure");
        return LeaderResponse::Ambiguous;
    };
    // Only a terminal status needs the body, so classify the others on
    // their headers.
    let status = response.status();
    if status == StatusCode::BAD_REQUEST || status == StatusCode::PAYLOAD_TOO_LARGE {
        return LeaderResponse::Deterministic(status);
    }
    if status != StatusCode::OK {
        debug!(leader = %leader.public_key, %status, "relayer forward ambiguous response");
        return LeaderResponse::Ambiguous;
    }
    let Ok(body) = leader_body(response).await else {
        debug!(leader = %leader.public_key, "relayer forward unreadable terminal response");
        return LeaderResponse::Ambiguous;
    };

    serde_json::from_slice::<TxStatus>(&body).map_or_else(
        |_| {
            debug!(leader = %leader.public_key, "relayer forward invalid terminal response");
            LeaderResponse::Ambiguous
        },
        LeaderResponse::Terminal,
    )
}

async fn submit_background_to_leader<E>(
    http: &Client<E, Full<Bytes>>,
    leader: &Leader,
    body: Bytes,
) -> (StatusCode, String)
where
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let Ok(response) = post_to_leader(http, leader, "/transactions/background", body).await else {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    };
    let status = response.status();
    leader_body(response).await.map_or_else(
        |()| (StatusCode::SERVICE_UNAVAILABLE, String::new()),
        |body| (status, String::from_utf8_lossy(&body).into_owned()),
    )
}

fn decode_batch(body: &Bytes, max_batch_bytes: usize) -> Result<usize, StatusCode> {
    if body.len() > max_request_bytes(max_batch_bytes) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let Some(max_transactions) = max_transaction_count(body.len()) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let cfg = (RangeCfg::new(1..=max_transactions), ());
    let transactions = Vec::<SignedTransaction<sha256::Sha256>>::decode_cfg(body.clone(), &cfg)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let total_bytes = transactions
        .iter()
        .map(EncodeSize::encode_size)
        .sum::<usize>();
    if total_bytes > max_batch_bytes {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    Ok(transactions.len())
}

const fn max_request_bytes(max_batch_bytes: usize) -> usize {
    max_batch_bytes.saturating_add(MAX_BATCH_LENGTH_PREFIX_BYTES)
}

fn max_transaction_count(body_len: usize) -> Option<usize> {
    let payload_len = body_len.saturating_sub(MIN_BATCH_LENGTH_PREFIX_BYTES);
    let max_transactions = payload_len / min_signed_transaction_bytes();
    (max_transactions > 0).then_some(max_transactions)
}

const fn min_signed_transaction_bytes() -> usize {
    constantinople_primitives::TransactionPublicKey::SIZE
        + constantinople_primitives::TransactionPublicKey::SIZE
        + 1
        + 1
        + constantinople_primitives::TransactionSignature::MIN_SIZE
}

fn requested_target_leader(headers: &HeaderMap) -> Option<String> {
    Some(
        headers
            .get(TARGET_LEADER_HEADER)?
            .to_str()
            .ok()?
            .to_lowercase(),
    )
}

fn requested_leader_fanout(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(LEADER_FANOUT_HEADER)?
        .to_str()
        .ok()?
        .parse::<usize>()
        .ok()
}

/// Requires an absolute `http` or `https` leader URL with a host.
///
/// # Panics
///
/// Panics if `url` is not one, so a bad config fails at startup instead of
/// leaving every forward to that leader ambiguous.
fn validate_leader_url(url: &str) {
    let uri = url
        .parse::<axum::http::Uri>()
        .unwrap_or_else(|_| panic!("leader url must be a valid URL: {url}"));
    assert!(
        matches!(uri.scheme_str(), Some("http" | "https")) && uri.host().is_some(),
        "leader url must be an http or https URL with a host: {url}"
    );
}

fn normalize_leaders(leaders: Vec<RelayerLeaderConfig>) -> Vec<Leader> {
    let mut leaders = leaders
        .into_iter()
        .map(|leader| {
            let public_key = leader.public_key.to_lowercase();
            validate_leader_url(&leader.url);
            Leader {
                sort_key: from_hex(&public_key)
                    .unwrap_or_else(|| panic!("leader public_key must be hex: {public_key}")),
                public_key,
                url: leader.url.trim_end_matches('/').to_string(),
            }
        })
        .collect::<Vec<_>>();
    leaders.sort_by(|left, right| {
        left.sort_key
            .cmp(&right.sort_key)
            .then_with(|| left.public_key.cmp(&right.public_key))
    });
    for pair in leaders.windows(2) {
        assert_ne!(
            pair[0].public_key, pair[1].public_key,
            "leader public_key must be unique: {}",
            pair[0].public_key
        );
    }
    leaders
}

fn next_leaders(leaders: &[Leader], observed_view: u64, fanout: usize) -> Vec<Leader> {
    if leaders.is_empty() {
        return Vec::new();
    }
    let observed = (observed_view % leaders.len() as u64) as usize;
    (0..fanout.min(leaders.len()))
        .map(|offset| leaders[(observed + 1 + offset) % leaders.len()].clone())
        .collect()
}

fn leader_by_id<'a>(leaders: &'a [Leader], public_key: &str) -> Option<&'a Leader> {
    leaders
        .iter()
        .find(|leader| leader.public_key == public_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use commonware_codec::Encode as _;
    use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
    use std::{
        future::Future,
        sync::atomic::{AtomicU16, AtomicUsize, Ordering},
    };
    use tokio::sync::Notify;
    use tower::ServiceExt as _;

    const DEFAULT_MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;

    fn leader(key: &str) -> Leader {
        Leader {
            public_key: key.to_string(),
            sort_key: from_hex(key).expect("hex key"),
            url: format!("http://{key}"),
        }
    }

    fn signed_transfer(seed: u64, nonce: u64) -> SignedTransaction<sha256::Sha256> {
        use commonware_cryptography::Signer as _;
        use constantinople_primitives::Transaction;

        let sender = ed25519::SigningKey::from_seed(seed);
        let recipient = ed25519::SigningKey::from_seed(seed + 1).public_key();
        Transaction::new(
            TransactionPublicKey::ed25519(sender.public_key()),
            TransactionPublicKey::ed25519(recipient),
            core::num::NonZeroU64::new(1).expect("non-zero"),
            nonce,
        )
        .seal_and_sign(&sender, b"relayer-test", &mut sha256::Sha256::default())
    }

    /// Serves `mock` on the simulated network and returns its URL.
    async fn spawn_mock_leader(context: &deterministic::Context, mock: Router) -> String {
        static NEXT_PORT: AtomicU16 = AtomicU16::new(20_000);
        let address = SocketAddr::from(([127, 0, 0, 1], NEXT_PORT.fetch_add(1, Ordering::Relaxed)));
        let listener = context.bind(address).await.expect("bind mock leader");
        context
            .child("mock_leader")
            .spawn(move |context| async move {
                server::serve(
                    context,
                    listener,
                    server::Config::default(),
                    TowerToHyperService::new(mock),
                )
                .await
                .expect("mock leader serve");
            });
        format!("http://{address}")
    }

    /// Resolves `future` unless `duration` elapses first.
    async fn timeout<T>(
        context: &deterministic::Context,
        duration: Duration,
        future: impl Future<Output = T>,
    ) -> Result<T, ()> {
        select! {
            output = future => Ok(output),
            _ = context.sleep(duration) => Err(()),
        }
    }

    fn mock_leader(key: &str, url: String) -> Leader {
        Leader {
            public_key: key.to_string(),
            sort_key: from_hex(key).expect("hex key"),
            url,
        }
    }

    fn test_state(
        context: &deterministic::Context,
        leaders: Vec<Leader>,
        client_response_timeout: Duration,
        leader_response_timeout: Duration,
    ) -> AppState<commonware_parallel::Sequential, deterministic::Context> {
        let (_, view_clock) = Observer::new();
        AppState {
            leaders: Arc::new(leaders),
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            account_reader: Arc::new(OnceLock::new()),
            view_clock,
            http: Client::new(context.child("leaders"), client::Config::default())
                .expect("test HTTP client configuration is valid"),
            forwards: Arc::new(context.child("forwards")),
            client_response_timeout,
            leader_response_timeout,
            strategy: commonware_parallel::Sequential,
            decode_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DECODES)),
            body_budget: BodyBudget::for_max_request(max_request_bytes(DEFAULT_MAX_BATCH_BYTES)),
        }
    }

    fn pinned_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(TARGET_LEADER_HEADER, HeaderValue::from_static("00"));
        headers.insert(LEADER_FANOUT_HEADER, HeaderValue::from_static("1"));
        headers
    }

    fn terminal_router(
        context: &deterministic::Context,
        status: TxStatus,
        delay: Duration,
        completion: Option<Arc<Notify>>,
    ) -> Router {
        let clock = Arc::new(context.child("mock_clock"));
        Router::new().route(
            "/transactions",
            post(move || {
                let completion = completion.clone();
                let clock = clock.clone();
                async move {
                    clock.sleep(delay).await;
                    if let Some(completion) = completion {
                        completion.notify_one();
                    }
                    status_response(status)
                }
            }),
        )
    }

    async fn counted_leaders(
        context: &deterministic::Context,
        count: usize,
    ) -> (Vec<Leader>, Vec<Arc<AtomicUsize>>) {
        let mut leaders = Vec::with_capacity(count);
        let mut requests = Vec::with_capacity(count);
        for index in 0..count {
            let request_count = Arc::new(AtomicUsize::new(0));
            let request_count_for_handler = request_count.clone();
            let router = Router::new().route(
                "/transactions",
                post(move || {
                    let request_count = request_count_for_handler.clone();
                    async move {
                        request_count.fetch_add(1, Ordering::Relaxed);
                        status_response(TxStatus::Dropped)
                    }
                }),
            );
            let key = format!("{index:02x}");
            leaders.push(mock_leader(&key, spawn_mock_leader(context, router).await));
            requests.push(request_count);
        }
        (leaders, requests)
    }

    #[test]
    fn decode_batch_reports_transaction_count() {
        let body = vec![signed_transfer(1, 0), signed_transfer(2, 0)].encode();

        assert_eq!(decode_batch(&body, DEFAULT_MAX_BATCH_BYTES), Ok(2));
    }

    #[test]
    fn decode_batch_rejects_malformed_bytes() {
        assert_eq!(
            decode_batch(&Bytes::from_static(b"not a batch"), DEFAULT_MAX_BATCH_BYTES),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn targets_next_two_views() {
        let leaders = vec![leader("00"), leader("01"), leader("02"), leader("03")];

        let targets = next_leaders(&leaders, 0, 2)
            .into_iter()
            .map(|leader| leader.public_key)
            .collect::<Vec<_>>();

        assert_eq!(targets, vec!["01", "02"]);
    }

    #[test]
    fn targets_cap_fanout_at_network_size() {
        let leaders = vec![leader("00"), leader("01"), leader("02")];

        let targets = next_leaders(&leaders, 1, 4)
            .into_iter()
            .map(|leader| leader.public_key)
            .collect::<Vec<_>>();

        assert_eq!(targets, vec!["02", "00", "01"]);
    }

    #[test]
    fn leader_urls_must_be_http_or_https() {
        validate_leader_url("http://127.0.0.1:8080");
        validate_leader_url("https://leader.example.com/base");
        for url in [
            "ftp://leader.example.com",
            "leader.example.com:8080",
            "https://",
            "",
        ] {
            assert!(
                std::panic::catch_unwind(|| validate_leader_url(url)).is_err(),
                "accepted {url:?}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "leader public_key must be unique")]
    fn duplicate_leader_ids_are_rejected() {
        normalize_leaders(vec![
            RelayerLeaderConfig {
                public_key: "00".to_string(),
                url: "http://first".to_string(),
            },
            RelayerLeaderConfig {
                public_key: "00".to_string(),
                url: "http://second".to_string(),
            },
        ]);
    }

    #[test]
    fn pinned_target_uses_background_once_and_proxies_terminal_response() {
        deterministic::Runner::default().start(|context| async move {
            let foreground_count = Arc::new(AtomicUsize::new(0));
            let background_count = Arc::new(AtomicUsize::new(0));
            let foreground_count_for_handler = foreground_count.clone();
            let background_count_for_handler = background_count.clone();
            let clock = Arc::new(context.child("mock_clock"));
            let mock = Router::new()
                .route(
                    "/transactions",
                    post(move || {
                        let foreground_count = foreground_count_for_handler.clone();
                        async move {
                            foreground_count.fetch_add(1, Ordering::Relaxed);
                            status_response(TxStatus::Dropped)
                        }
                    }),
                )
                .route(
                    "/transactions/background",
                    post(move |body: Bytes| {
                        let background_count = background_count_for_handler.clone();
                        let clock = clock.clone();
                        async move {
                            background_count.fetch_add(1, Ordering::Relaxed);
                            assert_eq!(body, Bytes::from_static(b"not a codec batch"));
                            clock.sleep(Duration::from_millis(30)).await;
                            (StatusCode::OK, r#"{"status":"finalized","height":7}"#)
                        }
                    }),
                );
            let url = spawn_mock_leader(&context, mock).await;
            let state = test_state(
                &context,
                vec![mock_leader("00", url)],
                Duration::from_millis(5),
                Duration::from_millis(10),
            );

            let response = submit(
                state,
                pinned_headers(),
                Bytes::from_static(b"not a codec batch"),
            )
            .await;

            assert_eq!(
                response,
                (
                    StatusCode::OK,
                    r#"{"status":"finalized","height":7}"#.to_string()
                )
            );
            assert_eq!(background_count.load(Ordering::Relaxed), 1);
            assert_eq!(foreground_count.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn unpinned_returns_fast_finalized_response() {
        deterministic::Runner::default().start(|context| async move {
            let slow = terminal_router(
                &context,
                TxStatus::Dropped,
                Duration::from_millis(200),
                None,
            );
            let finalized = terminal_router(
                &context,
                TxStatus::Finalized { height: 9 },
                Duration::ZERO,
                None,
            );
            let slow = mock_leader("00", spawn_mock_leader(&context, slow).await);
            let finalized = mock_leader("01", spawn_mock_leader(&context, finalized).await);
            let state = test_state(
                &context,
                vec![slow, finalized],
                Duration::from_millis(300),
                Duration::from_millis(400),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = timeout(
                &context,
                Duration::from_millis(100),
                submit(state, HeaderMap::new(), body),
            )
            .await
            .expect("finalized response should not wait for other leaders");

            assert_eq!(response, status_response(TxStatus::Finalized { height: 9 }));
        });
    }

    #[test]
    fn unpinned_returns_dropped_only_after_all_leaders_drop() {
        deterministic::Runner::default().start(|context| async move {
            let first = terminal_router(&context, TxStatus::Dropped, Duration::ZERO, None);
            let second =
                terminal_router(&context, TxStatus::Dropped, Duration::from_millis(20), None);
            let first = mock_leader("00", spawn_mock_leader(&context, first).await);
            let second = mock_leader("01", spawn_mock_leader(&context, second).await);
            let state = test_state(
                &context,
                vec![first, second],
                Duration::from_millis(100),
                Duration::from_millis(200),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;

            assert_eq!(response, status_response(TxStatus::Dropped));
        });
    }

    #[test]
    fn unpinned_dropped_waits_for_delayed_finalized() {
        deterministic::Runner::default().start(|context| async move {
            let dropped = terminal_router(&context, TxStatus::Dropped, Duration::ZERO, None);
            let finalized = terminal_router(
                &context,
                TxStatus::Finalized { height: 11 },
                Duration::from_millis(30),
                None,
            );
            let dropped = mock_leader("00", spawn_mock_leader(&context, dropped).await);
            let finalized = mock_leader("01", spawn_mock_leader(&context, finalized).await);
            let state = test_state(
                &context,
                vec![dropped, finalized],
                Duration::from_millis(100),
                Duration::from_millis(200),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;

            assert_eq!(
                response,
                status_response(TxStatus::Finalized { height: 11 })
            );
        });
    }

    #[test]
    fn unpinned_timeout_returns_accepted_while_owned_request_completes() {
        deterministic::Runner::default().start(|context| async move {
            let completion = Arc::new(Notify::new());
            let delayed = terminal_router(
                &context,
                TxStatus::Dropped,
                Duration::from_millis(50),
                Some(completion.clone()),
            );
            let delayed = mock_leader("00", spawn_mock_leader(&context, delayed).await);
            let state = test_state(
                &context,
                vec![delayed],
                Duration::from_millis(5),
                Duration::from_millis(100),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;

            assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
            timeout(&context, Duration::from_millis(200), completion.notified())
                .await
                .expect("owned request should complete after client timeout");
        });
    }

    #[test]
    fn unpinned_partial_waits_for_all_leaders() {
        deterministic::Runner::default().start(|context| async move {
            let completion = Arc::new(Notify::new());
            let partial = terminal_router(
                &context,
                TxStatus::PartiallyFinalized {
                    height: 12,
                    included: 1,
                    filtered: 1,
                },
                Duration::ZERO,
                None,
            );
            let dropped = terminal_router(
                &context,
                TxStatus::Dropped,
                Duration::from_millis(30),
                Some(completion.clone()),
            );
            let partial = mock_leader("00", spawn_mock_leader(&context, partial).await);
            let dropped = mock_leader("01", spawn_mock_leader(&context, dropped).await);
            let state = test_state(
                &context,
                vec![partial, dropped],
                Duration::from_millis(100),
                Duration::from_millis(200),
            );
            let body: Bytes = vec![signed_transfer(1, 0), signed_transfer(2, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;

            assert_eq!(
                response,
                status_response(TxStatus::PartiallyFinalized {
                    height: 12,
                    included: 1,
                    filtered: 1,
                })
            );
            timeout(&context, Duration::from_millis(10), completion.notified())
                .await
                .expect("partial result should wait for every leader");
        });
    }

    #[test]
    fn unpinned_single_transaction_fans_out_to_four_leaders() {
        deterministic::Runner::default().start(|context| async move {
            let (leaders, requests) = counted_leaders(&context, 5).await;
            let state = test_state(
                &context,
                leaders,
                Duration::from_millis(100),
                Duration::from_millis(200),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;
            let requests = requests
                .iter()
                .map(|count| count.load(Ordering::Relaxed))
                .collect::<Vec<_>>();

            assert_eq!(response, status_response(TxStatus::Dropped));
            assert_eq!(requests, vec![0, 1, 1, 1, 1]);
        });
    }

    #[test]
    fn unpinned_multi_transaction_batch_fans_out_to_two_leaders() {
        deterministic::Runner::default().start(|context| async move {
            let (leaders, requests) = counted_leaders(&context, 5).await;
            let state = test_state(
                &context,
                leaders,
                Duration::from_millis(100),
                Duration::from_millis(200),
            );
            let body: Bytes = vec![signed_transfer(1, 0), signed_transfer(2, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;
            let requests = requests
                .iter()
                .map(|count| count.load(Ordering::Relaxed))
                .collect::<Vec<_>>();

            assert_eq!(response, status_response(TxStatus::Dropped));
            assert_eq!(requests, vec![0, 1, 1, 0, 0]);
        });
    }

    #[test]
    fn unpinned_rejection_does_not_resolve_an_uncertain_copy() {
        deterministic::Runner::default().start(|context| async move {
            let rejected = Router::new().route(
                "/transactions",
                post(|| async { (StatusCode::BAD_REQUEST, String::new()) }),
            );
            let unresponsive = Router::new().route(
                "/transactions",
                post(|| async { std::future::pending::<(StatusCode, String)>().await }),
            );
            let rejected = mock_leader("00", spawn_mock_leader(&context, rejected).await);
            let unresponsive = mock_leader("01", spawn_mock_leader(&context, unresponsive).await);
            let state = test_state(
                &context,
                vec![rejected, unresponsive],
                Duration::from_millis(50),
                Duration::from_millis(100),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;

            assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
        });
    }

    #[test]
    fn unpinned_size_rejection_cannot_beat_finality() {
        deterministic::Runner::default().start(|context| async move {
            let rejected = Router::new()
                .route(
                    "/transactions",
                    post(|_: Bytes| async { status_response(TxStatus::Dropped) }),
                )
                .layer(DefaultBodyLimit::max(1));
            let finalized = terminal_router(
                &context,
                TxStatus::Finalized { height: 11 },
                Duration::from_millis(30),
                None,
            );
            let leaders = vec![
                mock_leader("00", spawn_mock_leader(&context, rejected).await),
                mock_leader("01", spawn_mock_leader(&context, finalized).await),
            ];
            let state = test_state(
                &context,
                leaders,
                Duration::from_millis(200),
                Duration::from_millis(400),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;

            assert_eq!(
                response,
                status_response(TxStatus::Finalized { height: 11 })
            );
        });
    }

    #[test]
    fn unpinned_unanimous_rejection_is_terminal() {
        deterministic::Runner::default().start(|context| async move {
            for status in [StatusCode::BAD_REQUEST, StatusCode::PAYLOAD_TOO_LARGE] {
                let rejected = || {
                    Router::new().route(
                        "/transactions",
                        post(move || async move { (status, String::new()) }),
                    )
                };
                let leaders = vec![
                    mock_leader("00", spawn_mock_leader(&context, rejected()).await),
                    mock_leader("01", spawn_mock_leader(&context, rejected()).await),
                ];
                let state = test_state(
                    &context,
                    leaders,
                    Duration::from_millis(200),
                    Duration::from_millis(400),
                );
                let body = vec![signed_transfer(1, 0)].encode();

                let response = submit(state, HeaderMap::new(), body).await;

                assert_eq!(response, (status, String::new()));
            }
        });
    }

    #[test]
    fn unpinned_dropped_and_uncertain_remains_pending() {
        deterministic::Runner::default().start(|context| async move {
            for status in [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE] {
                let uncertain = Router::new().route(
                    "/transactions",
                    post(move || async move { (status, "not a terminal status") }),
                );
                let leaders = vec![
                    mock_leader(
                        "00",
                        spawn_mock_leader(
                            &context,
                            terminal_router(&context, TxStatus::Dropped, Duration::ZERO, None),
                        )
                        .await,
                    ),
                    mock_leader("01", spawn_mock_leader(&context, uncertain).await),
                ];
                let state = test_state(
                    &context,
                    leaders,
                    Duration::from_millis(200),
                    Duration::from_millis(400),
                );
                let body = vec![signed_transfer(1, 0)].encode();

                let response = submit(state, HeaderMap::new(), body).await;

                assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
            }
        });
    }

    #[test]
    fn unpinned_partial_prefers_more_included_in_either_order() {
        deterministic::Runner::default().start(|context| async move {
            let preferred = TxStatus::PartiallyFinalized {
                height: 7,
                included: 3,
                filtered: 1,
            };
            let other = TxStatus::PartiallyFinalized {
                height: 9,
                included: 2,
                filtered: 2,
            };
            for outcomes in [[preferred, other], [other, preferred]] {
                let leaders = vec![
                    mock_leader(
                        "00",
                        spawn_mock_leader(
                            &context,
                            terminal_router(&context, outcomes[0], Duration::ZERO, None),
                        )
                        .await,
                    ),
                    mock_leader(
                        "01",
                        spawn_mock_leader(
                            &context,
                            terminal_router(&context, outcomes[1], Duration::from_millis(30), None),
                        )
                        .await,
                    ),
                ];
                let state = test_state(
                    &context,
                    leaders,
                    Duration::from_millis(200),
                    Duration::from_millis(400),
                );
                let body = (0..4)
                    .map(|nonce| signed_transfer(1, nonce))
                    .collect::<Vec<_>>()
                    .encode();

                let response = submit(state, HeaderMap::new(), body).await;

                assert_eq!(response, status_response(preferred));
            }
        });
    }

    #[test]
    fn unpinned_bounds_owned_leader_waits() {
        deterministic::Runner::default().start(|context| async move {
            let unresponsive = Router::new().route(
                "/transactions",
                post(|| async { std::future::pending::<(StatusCode, String)>().await }),
            );
            let unresponsive = mock_leader("00", spawn_mock_leader(&context, unresponsive).await);
            let state = test_state(
                &context,
                vec![unresponsive],
                Duration::from_millis(100),
                Duration::from_millis(15),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = timeout(
                &context,
                Duration::from_millis(50),
                submit(state, HeaderMap::new(), body),
            )
            .await
            .expect("owned leader wait should remain bounded");

            assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
        });
    }

    /// Submits through the handler with a body reservation, as the router does.
    async fn submit(
        state: AppState<commonware_parallel::Sequential, deterministic::Context>,
        headers: HeaderMap,
        body: Bytes,
    ) -> RelayResponse {
        let admission = state
            .body_budget
            .try_reserve(Some(body.len()))
            .expect("body budget has room");
        submit_transactions(State(state), Extension(admission), headers, body).await
    }

    fn post_request(body: Bytes) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("POST")
            .uri("/transactions")
            .header(axum::http::header::CONTENT_LENGTH, body.len())
            .body(axum::body::Body::from(body))
            .expect("request builds")
    }

    /// An account reader whose lookups panic.
    struct PanickingReader;

    impl AccountReader for PanickingReader {
        fn get<'a>(
            &'a self,
            _: TransactionPublicKey,
        ) -> futures::future::BoxFuture<
            'a,
            Result<Option<Account>, constantinople_mempool::webserver::AccountsUnavailable>,
        > {
            Box::pin(async { panic!("account lookup failed") })
        }
    }

    #[test]
    fn handler_panic_fails_only_its_request() {
        use commonware_cryptography::Signer as _;

        deterministic::Runner::default().start(|context| async move {
            let state = test_state(
                &context,
                Vec::new(),
                Duration::from_millis(5),
                Duration::from_millis(10),
            );
            let reader: Arc<dyn AccountReader> = Arc::new(PanickingReader);
            assert!(state.account_reader.set(reader).is_ok());
            let app = router(state);
            let key = TransactionPublicKey::ed25519(ed25519::SigningKey::from_seed(1).public_key());
            let lookup = axum::http::Request::builder()
                .uri(format!(
                    "/account/{}",
                    commonware_formatting::hex(&key.encode())
                ))
                .body(axum::body::Body::empty())
                .expect("request builds");
            let response = app.clone().oneshot(lookup).await.expect("router responds");
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

            let health = axum::http::Request::builder()
                .uri("/health")
                .body(axum::body::Body::empty())
                .expect("request builds");
            let response = app.oneshot(health).await.expect("router responds");
            assert_eq!(response.status(), StatusCode::OK);
        });
    }

    #[test]
    fn unpinned_rejection_is_classified_before_its_body() {
        deterministic::Runner::default().start(|context| async move {
            // The leader rejects the batch but never finishes the body.
            let rejecting = Router::new().route(
                "/transactions",
                post(|| async {
                    (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        axum::body::Body::from_stream(futures::stream::pending::<
                            Result<Bytes, std::io::Error>,
                        >()),
                    )
                }),
            );
            let rejecting = mock_leader("00", spawn_mock_leader(&context, rejecting).await);
            let state = test_state(
                &context,
                vec![rejecting],
                Duration::from_millis(100),
                Duration::from_secs(1),
            );
            let body: Bytes = vec![signed_transfer(1, 0)].encode();

            let response = submit(state, HeaderMap::new(), body).await;

            assert_eq!(response, (StatusCode::PAYLOAD_TOO_LARGE, String::new()));
        });
    }

    #[test]
    fn forward_keeps_its_body_reservation_until_it_ends() {
        deterministic::Runner::default().start(|context| async move {
            let unresponsive = Router::new().route(
                "/transactions",
                post(|| async { std::future::pending::<(StatusCode, String)>().await }),
            );
            let unresponsive = mock_leader("00", spawn_mock_leader(&context, unresponsive).await);
            let body: Bytes = vec![signed_transfer(1, 0)].encode();
            let mut state = test_state(
                &context,
                vec![unresponsive],
                Duration::from_millis(5),
                Duration::from_millis(50),
            );
            // The budget fits exactly one request.
            state.max_batch_bytes = body.len();
            let max_request = max_request_bytes(state.max_batch_bytes);
            state.body_budget = BodyBudget::new(max_request, max_request);
            let app = router(state);

            let response = app
                .clone()
                .oneshot(post_request(body.clone()))
                .await
                .expect("router responds");
            assert_eq!(response.status(), StatusCode::ACCEPTED);

            // The detached forward still holds the body, so the budget is full.
            let response = app
                .clone()
                .oneshot(post_request(body.clone()))
                .await
                .expect("router responds");
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

            // The forward gives up on the leader and returns the reservation.
            context.sleep(Duration::from_millis(60)).await;
            let response = app
                .oneshot(post_request(body))
                .await
                .expect("router responds");
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        });
    }
}
