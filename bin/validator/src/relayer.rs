//! Consensus-following transaction relayer.

use crate::{
    config::{RelayerConfig, RelayerLeaderConfig},
    evidence::InclusionProver,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{
        HeaderMap, HeaderValue, Method, StatusCode,
        header::{CONTENT_TYPE, RETRY_AFTER},
    },
    response::{IntoResponse, Response},
    routing::{get, post},
};
use commonware_actor::Feedback;
use commonware_codec::{Decode, EncodeSize, RangeCfg};
use commonware_consensus::{
    Epochable, Reporter, Viewable,
    types::{Epoch, Round, TermLength, View},
};
use commonware_cryptography::{Hasher as _, blake3};
use commonware_cryptography_blake3::Blake3;
use commonware_formatting::{from_hex, hex};
use commonware_parallel::Strategy;
use commonware_utils::{NZUsize, cache::Cache};
use constantinople_engine::types::EngineActivity;
use constantinople_mempool::webserver::{AccountReader, BatchStatus, TxStatus, fetch_account};
use constantinople_primitives::{
    SignedTransaction,
    epoch::{EPOCH_LENGTH, Identity, VoteTree},
};
use futures::{StreamExt, stream::FuturesUnordered};
use serde::Serialize;
use std::{
    cmp::Reverse,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot, watch};
use tower_http::cors::{Any, CorsLayer};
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

/// Maximum batches admitted to CPU decoding concurrently.
///
/// Batch decoding seal-hashes every transaction on the strategy's pool, which
/// the co-located validator engine also depends on; admitting one batch at a
/// time keeps client bursts from queueing CPU ahead of consensus work. The
/// owned permit moves into the pool job, so a client disconnect cannot
/// release it while the job runs.
const MAX_CONCURRENT_DECODES: usize = 1;

/// Only interrupted forwards need a record. Keep the leader indices for each
/// batch, bounded even when a client never retries.
type InterruptedBatches = Cache<blake3::Digest, Vec<usize>>;
const MAX_INTERRUPTED_BATCHES: std::num::NonZeroUsize = NZUsize!(4096);

fn record_interruption(history: &mut InterruptedBatches, id: blake3::Digest, leader: usize) {
    // A handoff can interrupt more streams than fit in the probation queue.
    // Admit the whole burst as expected retries in the main queue.
    let entry = history.get_or_insert_mut_expected_with_prior_key(id, Vec::new);

    // A reused slot still holds the previous batch's leaders.
    if entry.prior != Some(id) {
        entry.value.clear();
    }
    if !entry.value.contains(&leader) {
        entry.value.push(leader);
    }
}

type Activity = EngineActivity<Identity, VoteTree>;

#[derive(Clone)]
pub struct Observer {
    current_round: watch::Sender<Round>,
    term_length: TermLength,
}

#[derive(Clone)]
pub struct ViewClock {
    current_round: watch::Sender<Round>,
    term_length: TermLength,
    lookahead: u64,
    last_voting_epoch: u64,
}

impl ViewClock {
    pub(crate) fn with_schedule(mut self, lookahead: u64, checkpoints: usize) -> Self {
        // The final checkpoint authenticates a handoff but has no voter.
        self.last_voting_epoch = checkpoints.saturating_sub(2) as u64;
        self.lookahead = lookahead;
        self
    }

    /// During an uninterrupted first term each view adds a block. Genesis
    /// already occupies the first height of epoch zero.
    fn can_reach_boundary(&self, round: Round) -> bool {
        let last = EPOCH_LENGTH - u64::from(round.epoch().get() == 0);
        round.epoch().get() < self.last_voting_epoch
            && self.term_length.get() >= last
            && (1..last).contains(&self.lookahead)
            && (last - self.lookahead..=last).contains(&round.view().get())
    }
}

impl Observer {
    pub fn new(term_length: TermLength) -> (Self, ViewClock) {
        let (current_round, _) = watch::channel(Round::new(Epoch::zero(), View::zero()));
        (
            Self {
                current_round: current_round.clone(),
                term_length,
            },
            ViewClock {
                current_round,
                term_length,
                lookahead: 0,
                last_voting_epoch: 0,
            },
        )
    }
}

impl Reporter for Observer {
    type Activity = Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let view = activity_round(&activity, self.term_length);
        self.current_round.send_if_modified(|current| {
            if view <= *current {
                return false;
            }
            *current = view;
            true
        });
        Feedback::Ok
    }
}

/// A nullification abandons the rest of the term. The epoch keeps
/// late activity from moving the relayer back to an old leader.
fn activity_round(activity: &Activity, term_length: TermLength) -> Round {
    let view = if matches!(activity, Activity::Nullification(_)) {
        activity.view().term_end(term_length)
    } else {
        activity.view()
    };
    Round::new(activity.epoch(), view)
}

#[derive(Clone)]
pub struct ServerConfig<St: Strategy> {
    pub listen: SocketAddr,
    pub relayer: RelayerConfig,
    pub account_reader: Arc<OnceLock<Arc<dyn AccountReader>>>,
    /// Proves inclusion from the blocks this node finalized, for the reports it forwards.
    pub inclusion_prover: Option<Arc<dyn InclusionProver>>,
    pub view_clock: ViewClock,
    pub strategy: St,
    /// Signed-transaction byte budget derived from the encoded block limit.
    /// Must match the validators' mempool budget so accepted batches fit a proposal.
    pub max_batch_bytes: usize,
}

#[derive(Clone)]
struct AppState<St: Strategy> {
    leaders: Arc<Vec<Leader>>,
    interrupted: Arc<Mutex<InterruptedBatches>>,
    max_batch_bytes: usize,
    account_reader: Arc<OnceLock<Arc<dyn AccountReader>>>,
    inclusion_prover: Option<Arc<dyn InclusionProver>>,
    view_clock: ViewClock,
    http: reqwest::Client,
    client_response_timeout: Duration,
    leader_response_timeout: Duration,
    strategy: St,
    decode_permits: Arc<Semaphore>,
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

/// A finalization report that carries this node's inclusion evidence.
#[derive(Serialize)]
struct EvidencedReport {
    #[serde(flatten)]
    status: TxStatus,
    /// Hex-encoded transaction bundle, in the shape the explorer indexer serves.
    evidence: String,
}

/// A transaction whose finalization report this node tries to prove.
type Provable = (blake3::Digest, Arc<dyn InclusionProver>);

pub async fn serve<St: Strategy>(config: ServerConfig<St>) {
    let state = AppState {
        leaders: Arc::new(normalize_leaders(config.relayer.leaders)),
        interrupted: Arc::new(Mutex::new(Cache::new(MAX_INTERRUPTED_BATCHES))),
        max_batch_bytes: config.max_batch_bytes,
        account_reader: config.account_reader,
        inclusion_prover: config.inclusion_prover,
        view_clock: config.view_clock,
        http: reqwest::Client::builder()
            .connect_timeout(LEADER_CONNECT_TIMEOUT)
            .build()
            .expect("relayer HTTP client configuration is valid"),
        client_response_timeout: CLIENT_RESPONSE_TIMEOUT,
        leader_response_timeout: LEADER_RESPONSE_TIMEOUT,
        strategy: config.strategy,
        decode_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DECODES)),
    };
    let listen = config.listen;
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .expect("failed to bind relayer listener");
    axum::serve(listener, app)
        .await
        .expect("relayer HTTP server exited");
}

fn router<St: Strategy>(state: AppState<St>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([CONTENT_TYPE]);

    Router::new()
        .route("/transactions", post(handle_submission::<St>))
        .route(
            "/account/{public_key}",
            get(fetch_account).with_state(state.account_reader.clone()),
        )
        .route("/health", get(health))
        .route("/ready", get(ready::<St>))
        .layer(DefaultBodyLimit::max(max_request_bytes(
            state.max_batch_bytes,
        )))
        .layer(cors)
        .with_state(state)
}

async fn handle_submission<St: Strategy>(
    State(state): State<AppState<St>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(target) = requested_target_leader(&headers) {
        if body.len() > max_request_bytes(state.max_batch_bytes) {
            return (StatusCode::PAYLOAD_TOO_LARGE, String::new()).into_response();
        }
        if requested_leader_fanout(&headers).is_some_and(|fanout| fanout != 1) {
            return (StatusCode::BAD_REQUEST, String::new()).into_response();
        }
        return submit_to_pinned_leader(&state, body, &target).await;
    }

    // Decoding seal-hashes every transaction, so it runs on the strategy's
    // pool with the owned permit riding in the job to bound concurrent
    // decode CPU. Each transaction starts where the preceding one ends.
    let Ok(permit) = state.decode_permits.clone().acquire_owned().await else {
        return (StatusCode::INTERNAL_SERVER_ERROR, String::new()).into_response();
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
    let (body, (transactions, only)) = match decoded {
        Ok(decoded) => decoded,
        Err(status) => return (status, String::new()).into_response(),
    };

    let fanout = if transactions == 1 {
        SINGLE_TRANSACTION_FANOUT
    } else {
        BATCH_FANOUT
    };

    // Evidence covers one transaction, so only a batch of one is proven.
    let provable = only.zip(state.inclusion_prover.clone());
    submit_to_public_leaders(&state, body, fanout, provable)
        .await
        .into_response()
}

async fn submit_to_pinned_leader<St: Strategy>(
    state: &AppState<St>,
    body: Bytes,
    target: &str,
) -> Response {
    let Some(named) = leader_by_id(&state.leaders, target) else {
        return (StatusCode::BAD_REQUEST, String::new()).into_response();
    };
    let term_length = state.view_clock.term_length;
    if term_length == TermLength::ONE {
        return submit_background_to_leader(&state.http, named, body)
            .await
            .unwrap_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, String::new()))
            .into_response();
    }

    // The leader may already have proposed the boundary. Queue new batches
    // at its successor without interrupting requests still at the first leader.
    //
    //    epoch 1, lookahead 12          epoch 2
    //    view 243       244 ... 256  |  1
    //    send to A      send to B    |  keep waiting for B
    let clock = &state.view_clock;
    let mut current_round = clock.current_round.subscribe();
    let view = *current_round.borrow_and_update();
    let term = next_term(view, term_length);
    let destination = if term.1 == 1 && clock.can_reach_boundary(view) {
        (view.epoch().next(), 1)
    } else {
        term
    };

    // A term change that skips or ends the destination's turn interrupts
    // the wait but cannot cancel an accepted batch.
    //
    //   client       relayer       leader A       leader B
    //     |-- batch ---->|-- POST ---->|              |
    //     |<-- 503 ------|  term ends  | finalizes    |
    //     |-- retry ---->|----------- POST ---------->|
    //     |              |<--------- dropped ---------|
    //     |              |-- GET id -->|              |
    //     |<- finalized -|<-- height --|              |
    let index = first_leader(destination, state.leaders.len());
    let leader = &state.leaders[index];
    let (response, term_ended) = tokio::select! {
        response = submit_background_to_leader(&state.http, leader, body.clone()) => (response, false),
        Ok(_) = current_round.wait_for(|view| {
            let live = next_term(*view, term_length);
            live != term && live != destination
        }) => (None, true),
    };

    // Use the status endpoint's identifier. A successful batch or an explicit
    // refusal for lack of room needs neither a hash nor a history lookup.
    let batch_id = async move {
        state
            .strategy
            .spawn(body.len(), move |_: St| Blake3::hash(&[&body]))
            .await
    };
    let Some(response) = response else {
        let id = batch_id.await;
        let mut history = state
            .interrupted
            .lock()
            .expect("batch history lock poisoned");
        record_interruption(&mut history, id, index);

        // Only a term change supplies a new forwarding decision. A transport
        // failure still needs the client's normal backoff.
        let mut response = (StatusCode::SERVICE_UNAVAILABLE, String::new()).into_response();
        if term_ended {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("0"));
        }
        return response;
    };

    // A full finalization settles every copy. A drop or a partial result
    // describes only this leader's attempt.
    if response.0 != StatusCode::OK {
        return response.into_response();
    }
    let partial = match serde_json::from_str::<TxStatus>(&response.1) {
        Ok(TxStatus::Dropped) => false,
        Ok(TxStatus::PartiallyFinalized { .. }) => true,
        _ => return response.into_response(),
    };
    let id = batch_id.await;
    let mut prior = state
        .interrupted
        .lock()
        .expect("batch history lock poisoned")
        .peek(&id)
        .cloned()
        .unwrap_or_default();
    prior.retain(|&other| other != index);
    if prior.is_empty() {
        return response.into_response();
    }

    // A partial POST only gives counts. Read its digest lists too so a payment
    // observed at two leaders is counted once.
    if partial {
        prior.push(index);
    }
    tokio::time::timeout(
        state.client_response_timeout,
        reconcile_batch(state, id, prior),
    )
    .await
    .ok()
    .flatten()
    .map_or_else(|| (StatusCode::ACCEPTED, String::new()), status_response)
    .into_response()
}

/// A former leader can keep an unproposed batch queued until its next term.
/// Read its current status without submitting it again or waiting for a proposal.
async fn reconcile_batch<St: Strategy>(
    state: &AppState<St>,
    id: blake3::Digest,
    leaders: Vec<usize>,
) -> Option<TxStatus> {
    let mut reads = leaders
        .into_iter()
        .map(|index| async move {
            let url = format!("{}/transactions/{id}", state.leaders[index].url);
            let response = state.http.get(url).send().await.ok()?;
            if response.status() != StatusCode::OK {
                return None;
            }
            response.json::<BatchStatus>().await.ok()
        })
        .collect::<FuturesUnordered<_>>();

    // Every copy describes the same input. A digest is missing only if every
    // partial report lists it as filtered. Preserve repeated input positions.
    let mut partial: Option<(u64, usize, Vec<String>)> = None;
    let mut uncertain = false;
    while let Some(status) = reads.next().await {
        match status {
            Some(BatchStatus::Finalized { height }) => return Some(TxStatus::Finalized { height }),
            Some(BatchStatus::Dropped) => {}
            Some(BatchStatus::Accepted) | None => uncertain = true,
            Some(BatchStatus::PartiallyFinalized {
                height,
                included,
                filtered,
            }) => {
                if let Some((latest, _, missing)) = &mut partial {
                    *latest = (*latest).max(height);
                    let included = included.into_iter().collect::<ahash::AHashSet<_>>();
                    missing.retain(|digest| !included.contains(digest));
                    if missing.is_empty() {
                        return Some(TxStatus::Finalized { height: *latest });
                    }
                } else {
                    partial = Some((height, included.len() + filtered.len(), filtered));
                }
            }
        }
    }

    // Without a definitive answer, the client cannot safely advance its wallet.
    if uncertain {
        return None;
    }
    Some(match partial {
        Some((height, total, missing)) => TxStatus::PartiallyFinalized {
            height,
            included: (total - missing.len()) as u64,
            filtered: missing.len() as u64,
        },
        None => TxStatus::Dropped,
    })
}

async fn submit_to_public_leaders<St: Strategy>(
    state: &AppState<St>,
    body: Bytes,
    fanout: usize,
    provable: Option<Provable>,
) -> RelayResponse {
    if state.leaders.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    }

    let view = *state.view_clock.current_round.borrow();
    let targets = next_leaders(&state.leaders, view, state.view_clock.term_length, fanout);
    let http = state.http.clone();
    let leader_response_timeout = state.leader_response_timeout;
    let (response_tx, response_rx) = oneshot::channel();

    tokio::spawn(async move {
        forward_to_targets(
            http,
            targets,
            body,
            leader_response_timeout,
            provable,
            response_tx,
        )
        .await;
    });

    match tokio::time::timeout(state.client_response_timeout, response_rx).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) | Err(_) => (StatusCode::ACCEPTED, String::new()),
    }
}

async fn forward_to_targets(
    http: reqwest::Client,
    targets: Vec<Leader>,
    body: Bytes,
    leader_response_timeout: Duration,
    provable: Option<Provable>,
    response_tx: oneshot::Sender<RelayResponse>,
) {
    let target_count = targets.len();
    let mut sends = targets
        .into_iter()
        .map(|leader| {
            let http = http.clone();
            let body = body.clone();
            async move {
                tokio::time::timeout(
                    leader_response_timeout,
                    forward_to_leader(&http, &leader, body),
                )
                .await
                .unwrap_or(LeaderResponse::Ambiguous)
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
            LeaderResponse::Terminal(status @ TxStatus::Finalized { height }) => {
                // Only the first finalization report is answered, with evidence from this
                // node's own copy of the block when it has one in time. A client that has
                // stopped waiting is not proven to.
                if response_tx
                    .as_ref()
                    .is_some_and(|response| !response.is_closed())
                {
                    let evidence = match &provable {
                        Some((digest, prover)) => prover.prove(height, *digest).await,
                        None => None,
                    };
                    send_once(&mut response_tx, finalized_response(status, evidence));
                }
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

/// Serializes a finalization report, with `evidence` when this node proved inclusion.
fn finalized_response(status: TxStatus, evidence: Option<Vec<u8>>) -> RelayResponse {
    let Some(evidence) = evidence else {
        return status_response(status);
    };
    serde_json::to_string(&EvidencedReport {
        status,
        evidence: hex(&evidence),
    })
    .map_or_else(
        |_| (StatusCode::INTERNAL_SERVER_ERROR, String::new()),
        |body| (StatusCode::OK, body),
    )
}

async fn health() -> StatusCode {
    StatusCode::OK
}

async fn ready<St: Strategy>(State(state): State<AppState<St>>) -> StatusCode {
    if state.leaders.is_empty() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    StatusCode::OK
}

async fn forward_to_leader(http: &reqwest::Client, leader: &Leader, body: Bytes) -> LeaderResponse {
    let response = match http
        .post(format!("{}/transactions", leader.url))
        .header("content-type", "application/octet-stream")
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            debug!(leader = %leader.public_key, "relayer forward transient failure");
            return LeaderResponse::Ambiguous;
        }
    };
    if response.status() == StatusCode::BAD_REQUEST
        || response.status() == StatusCode::PAYLOAD_TOO_LARGE
    {
        return LeaderResponse::Deterministic(response.status());
    }
    if response.status() != StatusCode::OK {
        debug!(leader = %leader.public_key, status = %response.status(), "relayer forward ambiguous response");
        return LeaderResponse::Ambiguous;
    }

    response.json::<TxStatus>().await.map_or_else(
        |_| {
            debug!(leader = %leader.public_key, "relayer forward invalid terminal response");
            LeaderResponse::Ambiguous
        },
        LeaderResponse::Terminal,
    )
}

async fn submit_background_to_leader(
    http: &reqwest::Client,
    leader: &Leader,
    body: Bytes,
) -> Option<RelayResponse> {
    let response = http
        .post(format!("{}/transactions/background", leader.url))
        .header("content-type", "application/octet-stream")
        .body(body)
        .send()
        .await
        .ok()?;
    Some((response.status(), response.text().await.ok()?))
}

/// Returns the batch's transaction count, and the digest of its transaction when it holds
/// exactly one.
fn decode_batch(
    body: &Bytes,
    max_batch_bytes: usize,
) -> Result<(usize, Option<blake3::Digest>), StatusCode> {
    if body.len() > max_request_bytes(max_batch_bytes) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let Some(max_transactions) = max_transaction_count(body.len()) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let cfg = (RangeCfg::new(1..=max_transactions), ());
    let transactions = Vec::<SignedTransaction<Blake3>>::decode_cfg(body.clone(), &cfg)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let total_bytes = transactions
        .iter()
        .map(EncodeSize::encode_size)
        .sum::<usize>();
    if total_bytes > max_batch_bytes {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let only = match transactions.as_slice() {
        [transaction] => Some(*transaction.message_digest()),
        _ => None,
    };
    Ok((transactions.len(), only))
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
    SignedTransaction::<Blake3>::MIN_SIZE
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

fn normalize_leaders(leaders: Vec<RelayerLeaderConfig>) -> Vec<Leader> {
    let mut leaders = leaders
        .into_iter()
        .map(|leader| {
            let public_key = leader.public_key.to_lowercase();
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

/// A view reset always starts a new term, even if its index repeats.
const fn next_term(round: Round, term_length: TermLength) -> (Epoch, u64) {
    (
        round.epoch(),
        View::new(round.view().get().saturating_add(1)).term_index(term_length),
    )
}

/// Follow the same rotation as the unshuffled Simplex round-robin elector.
const fn first_leader((epoch, term): (Epoch, u64), count: usize) -> usize {
    (epoch.get().wrapping_add(term) % count as u64) as usize
}

fn next_leaders(
    leaders: &[Leader],
    round: Round,
    term_length: TermLength,
    fanout: usize,
) -> Vec<Leader> {
    if leaders.is_empty() {
        return Vec::new();
    }
    let first = first_leader(next_term(round, term_length), leaders.len());
    (0..fanout.min(leaders.len()))
        .map(|offset| leaders[(first + offset) % leaders.len()].clone())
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
    use commonware_codec::Encode as _;
    use commonware_consensus::{
        simplex::types::Nullification,
        types::{Epoch, Round},
    };
    use constantinople_primitives::{
        epoch::PrivateKey,
        fixtures::{Committee, wallet},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    const DEFAULT_MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;
    const STABLE_TERM: TermLength = TermLength::new(std::num::NonZeroU32::new(1_000_000).unwrap());

    async fn submit_transactions(
        state: State<AppState<commonware_parallel::Sequential>>,
        headers: HeaderMap,
        body: Bytes,
    ) -> RelayResponse {
        let response = handle_submission(state, headers, body).await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    fn leader(key: &str) -> Leader {
        Leader {
            public_key: key.to_string(),
            sort_key: from_hex(key).expect("hex key"),
            url: format!("http://{key}"),
        }
    }

    fn leader_keys(leaders: Vec<Leader>) -> Vec<String> {
        leaders
            .into_iter()
            .map(|leader| leader.public_key)
            .collect()
    }

    fn signed_transfer(seed: u64, position: u64) -> SignedTransaction<Blake3> {
        let sender = wallet(seed);
        let recipient = wallet(seed + 1).public_key();
        sender
            .sign_reserved(position, recipient, core::num::NonZeroU64::MIN)
            .unwrap()
    }

    async fn spawn_mock_leader(mock: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock leader");
        let leader_url = format!("http://{}", listener.local_addr().expect("mock addr"));
        tokio::spawn(async move {
            axum::serve(listener, mock)
                .await
                .expect("mock leader serve");
        });
        leader_url
    }

    fn mock_leader(key: &str, url: String) -> Leader {
        Leader {
            public_key: key.to_string(),
            sort_key: from_hex(key).expect("hex key"),
            url,
        }
    }

    fn test_state(
        leaders: Vec<Leader>,
        client_response_timeout: Duration,
        leader_response_timeout: Duration,
    ) -> AppState<commonware_parallel::Sequential> {
        let (_, view_clock) = Observer::new(TermLength::ONE);
        AppState {
            leaders: Arc::new(leaders),
            interrupted: Arc::new(Mutex::new(Cache::new(MAX_INTERRUPTED_BATCHES))),
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            account_reader: Arc::new(OnceLock::new()),
            inclusion_prover: None,
            view_clock,
            http: reqwest::Client::builder()
                .build()
                .expect("test HTTP client configuration is valid"),
            client_response_timeout,
            leader_response_timeout,
            strategy: commonware_parallel::Sequential,
            decode_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DECODES)),
        }
    }

    fn pinned_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(TARGET_LEADER_HEADER, HeaderValue::from_static("00"));
        headers.insert(LEADER_FANOUT_HEADER, HeaderValue::from_static("1"));
        headers
    }

    fn terminal_router(
        status: TxStatus,
        delay: Duration,
        completion: Option<Arc<Notify>>,
    ) -> Router {
        Router::new().route(
            "/transactions",
            post(move || {
                let completion = completion.clone();
                async move {
                    tokio::time::sleep(delay).await;
                    if let Some(completion) = completion {
                        completion.notify_one();
                    }
                    status_response(status)
                }
            }),
        )
    }

    async fn counted_leaders(
        count: usize,
        route: &'static str,
    ) -> (Vec<Leader>, Vec<Arc<AtomicUsize>>) {
        let mut leaders = Vec::with_capacity(count);
        let mut requests = Vec::with_capacity(count);
        for index in 0..count {
            let request_count = Arc::new(AtomicUsize::new(0));
            let request_count_for_handler = request_count.clone();
            let router = Router::new().route(
                route,
                post(move || {
                    let request_count = request_count_for_handler.clone();
                    async move {
                        request_count.fetch_add(1, Ordering::Relaxed);
                        status_response(TxStatus::Dropped)
                    }
                }),
            );
            let key = format!("{index:02x}");
            leaders.push(mock_leader(&key, spawn_mock_leader(router).await));
            requests.push(request_count);
        }
        (leaders, requests)
    }

    fn request_counts(requests: &[Arc<AtomicUsize>]) -> Vec<usize> {
        requests
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .collect()
    }

    /// Signals `received` when a background submission arrives and answers it
    /// as finalized only once `release` is notified.
    fn held_background_router(received: Arc<Notify>, release: Arc<Notify>) -> Router {
        Router::new().route(
            "/transactions/background",
            post(move || {
                let received = received.clone();
                let release = release.clone();
                async move {
                    received.notify_one();
                    release.notified().await;
                    status_response(TxStatus::Finalized { height: 3 })
                }
            }),
        )
    }

    fn round(view: u64) -> Round {
        Round::new(Epoch::zero(), View::new(view))
    }

    fn nullification(view: u64) -> Activity {
        let committee = Committee::new(0);
        let votes = committee
            .signers
            .iter()
            .map(|signer| {
                commonware_consensus::simplex::types::Nullify::sign::<blake3::Digest>(
                    signer,
                    round(view),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        Activity::Nullification(
            Nullification::from_nullifies(
                &committee.signers[0],
                commonware_utils::non_empty![@&votes],
                &commonware_parallel::Sequential,
            )
            .unwrap(),
        )
    }

    #[test]
    fn decode_batch_reports_transaction_count() {
        let first = signed_transfer(1, 0);
        let body = vec![first.clone(), signed_transfer(2, 0)].encode();
        assert_eq!(decode_batch(&body, DEFAULT_MAX_BATCH_BYTES), Ok((2, None)));

        // A batch of one also names its transaction.
        let digest = *first.message_digest();
        assert_eq!(
            decode_batch(&vec![first].encode(), DEFAULT_MAX_BATCH_BYTES),
            Ok((1, Some(digest)))
        );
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

        let targets = leader_keys(next_leaders(&leaders, round(0), TermLength::ONE, 2));

        assert_eq!(targets, vec!["01", "02"]);
    }

    #[test]
    fn targets_cap_fanout_at_network_size() {
        let leaders = vec![leader("00"), leader("01"), leader("02")];

        let targets = leader_keys(next_leaders(&leaders, round(1), TermLength::ONE, 4));

        assert_eq!(targets, vec!["02", "00", "01"]);
    }

    #[test]
    fn single_view_terms_target_the_leaders_of_the_following_views() {
        let leaders = vec![leader("00"), leader("01"), leader("02"), leader("03")];

        for view in 0..12 {
            for fanout in 1..=leaders.len() {
                let expected = (0..fanout)
                    .map(|offset| {
                        leaders[(view + 1 + offset) % leaders.len()]
                            .public_key
                            .clone()
                    })
                    .collect::<Vec<_>>();
                let targets = leader_keys(next_leaders(
                    &leaders,
                    round(view as u64),
                    TermLength::ONE,
                    fanout,
                ));
                assert_eq!(targets, expected, "view {view}, fanout {fanout}");
            }
        }
    }

    #[test]
    fn stable_term_targets_one_leader_until_the_next_term() {
        let leaders = vec![leader("00"), leader("01"), leader("02")];

        for view in [0, 1, 500_000, 999_999] {
            assert_eq!(
                leader_keys(next_leaders(&leaders, round(view), STABLE_TERM, 2)),
                vec!["01", "02"],
                "view {view}"
            );
        }
        assert_eq!(
            leader_keys(next_leaders(&leaders, round(1_000_000), STABLE_TERM, 2)),
            vec!["02", "00"]
        );
    }

    #[test]
    fn schedule_matches_the_round_robin_elector() {
        use commonware_consensus::{
            simplex::elector::{Config as ElectorConfig, Elector as _, RoundRobin},
            types::ViewDelta,
        };
        use commonware_cryptography::Signer as _;
        use commonware_formatting::hex;
        use commonware_utils::{TryCollect as _, ordered::Set};
        type Scheme = constantinople_primitives::epoch::VoteScheme;

        let keys = (0..5)
            .map(|seed| PrivateKey::from_seed(seed).public_key())
            .collect::<Vec<_>>();
        let participants: Set<Identity> = keys.iter().cloned().try_collect().unwrap();
        let leaders = normalize_leaders(
            keys.iter()
                .map(|key| RelayerLeaderConfig {
                    public_key: hex(&key.encode()),
                    url: "http://leader".to_string(),
                })
                .collect(),
        );
        let term_length = TermLength::new(std::num::NonZeroU32::new(3).unwrap());
        let configs = [
            (TermLength::ONE, RoundRobin::<Blake3>::default()),
            (
                term_length,
                RoundRobin::default().with_term(
                    term_length,
                    commonware_utils::NZDuration!(Duration::from_secs(1)),
                    ViewDelta::new(0),
                ),
            ),
        ];

        for (term_length, config) in configs {
            let elector = ElectorConfig::<Scheme>::build(config, &participants);
            for (epoch, view) in
                (0..3).flat_map(|epoch| (0..20).map(move |view| (Epoch::new(epoch), view)))
            {
                let elected = elector.elect(Round::new(epoch, View::new(view + 1)), ());
                assert_eq!(
                    next_leaders(&leaders, Round::new(epoch, View::new(view)), term_length, 1)[0]
                        .public_key,
                    hex(&participants[usize::from(elected)].encode()),
                    "term length {term_length}, view {view}"
                );
            }
        }
    }

    #[test]
    fn nullification_advances_to_the_next_term_leader() {
        let leaders = vec![leader("00"), leader("01"), leader("02")];

        for (term_length, expected) in [(TermLength::ONE, "01"), (STABLE_TERM, "02")] {
            let (mut observer, view_clock) = Observer::new(term_length);
            let _ = observer.report(nullification(3));
            let view = *view_clock.current_round.borrow();

            assert_eq!(
                leader_keys(next_leaders(&leaders, view, term_length, 1)),
                vec![expected],
                "term length {term_length}"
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

    #[tokio::test]
    async fn pinned_target_uses_background_once_and_proxies_terminal_response() {
        let foreground_count = Arc::new(AtomicUsize::new(0));
        let background_count = Arc::new(AtomicUsize::new(0));
        let foreground_count_for_handler = foreground_count.clone();
        let background_count_for_handler = background_count.clone();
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
                    async move {
                        background_count.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(body, Bytes::from_static(b"not a codec batch"));
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        (StatusCode::OK, r#"{"status":"finalized","height":7}"#)
                    }
                }),
            );
        let url = spawn_mock_leader(mock).await;
        let state = test_state(
            vec![mock_leader("00", url)],
            Duration::from_millis(5),
            Duration::from_millis(10),
        );

        let response = submit_transactions(
            State(state),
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
    }

    #[tokio::test]
    async fn pinned_target_follows_the_term_leader_only_under_long_terms() {
        for (term_length, expected) in [(TermLength::ONE, [1, 0]), (STABLE_TERM, [0, 1])] {
            let (leaders, requests) = counted_leaders(2, "/transactions/background").await;
            let mut state = test_state(
                leaders,
                Duration::from_millis(100),
                Duration::from_millis(200),
            );
            state.view_clock = Observer::new(term_length).1;

            let response = submit_transactions(
                State(state),
                pinned_headers(),
                Bytes::from_static(b"not a codec batch"),
            )
            .await;

            assert_eq!(response, status_response(TxStatus::Dropped));
            assert_eq!(
                request_counts(&requests),
                expected,
                "term length {term_length}"
            );
        }
    }

    #[tokio::test]
    async fn pinned_unknown_target_is_rejected_under_long_terms() {
        let mut state = test_state(
            vec![leader("01")],
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        state.view_clock = Observer::new(STABLE_TERM).1;

        let response = submit_transactions(
            State(state),
            pinned_headers(),
            Bytes::from_static(b"not a codec batch"),
        )
        .await;

        assert_eq!(response, (StatusCode::BAD_REQUEST, String::new()));
    }

    #[tokio::test]
    async fn capacity_and_transport_failures_keep_the_normal_backoff() {
        // One leader supplies its own hint. The other closes without a reply.
        let full = Router::new().route(
            "/transactions/background",
            post(|| async { (StatusCode::SERVICE_UNAVAILABLE, [(RETRY_AFTER, "0")]) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let interrupted = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            drop(listener.accept().await.unwrap());
        });

        // Only the relayer knows whether the term changed during the wait.
        for url in [spawn_mock_leader(full).await, interrupted] {
            let mut state = test_state(
                vec![mock_leader("00", url)],
                Duration::from_secs(1),
                Duration::from_secs(1),
            );
            state.view_clock = Observer::new(STABLE_TERM).1;
            let response = handle_submission(State(state), pinned_headers(), Bytes::new()).await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(!response.headers().contains_key(RETRY_AFTER));
        }
    }

    #[tokio::test]
    async fn pinned_batch_is_released_when_its_term_ends() {
        for nullify in [true, false] {
            let (mut leaders, requests) = counted_leaders(3, "/transactions/background").await;
            let received = Arc::new(Notify::new());
            let held = held_background_router(received.clone(), Arc::new(Notify::new())).route(
                "/transactions/{id}",
                get(|| async { status_response(TxStatus::Dropped) }),
            );
            leaders[1] = mock_leader("01", spawn_mock_leader(held).await);
            let mut state = test_state(
                leaders,
                Duration::from_millis(100),
                Duration::from_millis(200),
            );
            let (mut observer, view_clock) = Observer::new(STABLE_TERM);
            state.view_clock = view_clock.clone();
            let body = Bytes::from_static(b"not a codec batch");

            let submission = tokio::spawn(handle_submission(
                State(state.clone()),
                pinned_headers(),
                body.clone(),
            ));
            tokio::time::timeout(Duration::from_secs(1), received.notified())
                .await
                .expect("the first-term leader should receive the batch");
            if nullify {
                let _ = observer.report(nullification(3));
            } else {
                view_clock
                    .current_round
                    .send_replace(round(STABLE_TERM.get()));
            }
            let response = tokio::time::timeout(Duration::from_secs(1), submission)
                .await
                .expect("leaving the term should release the pinned batch")
                .expect("submission task should not panic");
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()[RETRY_AFTER], "0");

            let response = submit_transactions(State(state), pinned_headers(), body).await;

            assert_eq!(response, status_response(TxStatus::Dropped));
            assert_eq!(
                request_counts(&requests),
                vec![0, 0, 1],
                "nullify {nullify}"
            );
        }
    }

    #[test]
    fn background_lookahead_stops_at_the_last_voting_epoch() {
        // Genesis takes the first height of epoch zero. The last of the
        // four checkpoints has no proposals of its own.
        let clock = Observer::new(STABLE_TERM).1.with_schedule(12, 4);
        assert!(!clock.can_reach_boundary(round(242)));
        assert!(clock.can_reach_boundary(round(243)));
        let at = |epoch, view| Round::new(Epoch::new(epoch), View::new(view));
        assert!(!clock.can_reach_boundary(at(1, 243)));
        assert!(clock.can_reach_boundary(at(1, 244)));
        assert!(!clock.can_reach_boundary(at(2, 244)));

        // A skipped term breaks the correspondence between views and heights.
        assert!(!clock.can_reach_boundary(round(STABLE_TERM.get())));
        let short = TermLength::new(std::num::NonZeroU32::new(16).unwrap());
        assert!(
            !Observer::new(short)
                .1
                .with_schedule(12, 4)
                .can_reach_boundary(round(244))
        );
        for views in [0, EPOCH_LENGTH, u64::MAX] {
            assert!(
                !clock
                    .clone()
                    .with_schedule(views, 4)
                    .can_reach_boundary(round(244))
            );
        }
    }

    #[tokio::test]
    async fn queued_batch_survives_the_change_to_its_leader() {
        // Hold the incoming leader's reply across the change of epoch.
        let (mut leaders, requests) = counted_leaders(3, "/transactions/background").await;
        let received = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let held = held_background_router(received.clone(), release.clone());
        leaders[2] = mock_leader("02", spawn_mock_leader(held).await);
        let mut state = test_state(
            leaders,
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        state.view_clock = Observer::new(STABLE_TERM).1.with_schedule(12, 3);
        let rounds = state.view_clock.current_round.clone();

        // The last request outside the window goes to the current leader.
        rounds.send_replace(round(242));
        let body = Bytes::from_static(b"current");
        let response = submit_transactions(State(state.clone()), pinned_headers(), body).await;
        assert_eq!(response, status_response(TxStatus::Dropped));
        assert_eq!(request_counts(&requests), vec![0, 1, 0]);

        // The next request reaches the successor before the epoch changes.
        rounds.send_replace(round(243));
        let body = Bytes::from_static(b"next");
        let mut request = Box::pin(submit_transactions(State(state), pinned_headers(), body));
        tokio::select! {
            _ = received.notified() => {}
            _ = &mut request => panic!("queued batch returned before the leader replied"),
            _ = tokio::time::sleep(Duration::from_secs(1)) => panic!("batch never reached the next leader"),
        }

        // Poll with the new term visible before making the HTTP response ready.
        rounds.send_replace(Round::new(Epoch::new(1), View::new(1)));
        assert!(futures::poll!(&mut request).is_pending());
        release.notify_one();
        let response = tokio::time::timeout(Duration::from_secs(1), request)
            .await
            .expect("the successor's reply should resolve the batch");
        assert_eq!(response, status_response(TxStatus::Finalized { height: 3 }));
    }

    #[test]
    fn interrupted_batch_reuses_storage_without_stale_leaders() {
        let mut history = InterruptedBatches::new(NZUsize!(1));
        let old = Blake3::hash(&[b"old"]);
        let new = Blake3::hash(&[b"new"]);

        // Several attempts at the same leader require only one status read.
        for leader in [1, 1, 2] {
            record_interruption(&mut history, old, leader);
        }
        assert_eq!(history.peek(&old).unwrap(), &[1, 2]);

        // A new batch reuses the only slot.
        record_interruption(&mut history, new, 3);
        assert!(history.peek(&old).is_none());
        assert_eq!(history.peek(&new).unwrap(), &[3]);
    }

    /// Each earlier leader receives the same signed batch and loses its reply
    /// at an epoch boundary. The last attempt reaches leader zero.
    async fn retry_after_handoffs(
        earlier: Vec<Option<BatchStatus>>,
        last: TxStatus,
        details: Option<BatchStatus>,
    ) -> RelayResponse {
        let body = vec![
            signed_transfer(1, 0),
            signed_transfer(2, 0),
            signed_transfer(3, 0),
        ]
        .encode();
        let path = format!("/transactions/{}", Blake3::hash(&[&body]));
        let received = Arc::new(Notify::new());
        let mut leaders = Vec::new();
        for (index, report) in std::iter::once(details).chain(earlier).enumerate() {
            let mut router = if index == 0 {
                Router::new().route(
                    "/transactions/background",
                    post(move || async move { status_response(last) }),
                )
            } else {
                held_background_router(received.clone(), Arc::new(Notify::new()))
            };
            if let Some(report) = report {
                router = router.route(
                    &path,
                    get(move || std::future::ready(axum::Json(report.clone()))),
                );
            }
            leaders.push(mock_leader(
                &format!("{index:02x}"),
                spawn_mock_leader(router).await,
            ));
        }

        // Interrupt each forward only once that leader has received the request.
        let mut state = test_state(
            leaders,
            Duration::from_millis(200),
            Duration::from_millis(200),
        );
        state.view_clock = Observer::new(STABLE_TERM).1;
        let record_others = |range: std::ops::Range<usize>| {
            let mut history = state.interrupted.lock().unwrap();
            for i in range {
                let id = Blake3::hash(&[&i.to_le_bytes()]);
                record_interruption(&mut history, id, 1);
            }
        };

        // Start the handoff with a full history of unrelated batches.
        let limit = MAX_INTERRUPTED_BATCHES.get();
        record_others(0..limit);
        for epoch in 1..state.leaders.len() {
            let wait = tokio::spawn(submit_transactions(
                State(state.clone()),
                pinned_headers(),
                body.clone(),
            ));
            tokio::time::timeout(Duration::from_secs(1), received.notified())
                .await
                .unwrap();
            state
                .view_clock
                .current_round
                .send_replace(Round::new(Epoch::new(epoch as u64), View::zero()));
            assert_eq!(wait.await.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
        }

        // The first interrupted stream can be the last to retry.
        record_others(limit..limit + 511);

        // An unrelated body must still get the last leader's own result.
        let other = vec![
            signed_transfer(4, 0),
            signed_transfer(5, 0),
            signed_transfer(6, 0),
        ]
        .encode();
        let response = submit_transactions(State(state.clone()), pinned_headers(), other).await;
        assert_eq!(response, status_response(last));
        submit_transactions(State(state), pinned_headers(), body).await
    }

    #[tokio::test]
    async fn pinned_retry_honors_the_previous_leaders_finalization() {
        let original = Some(BatchStatus::Finalized { height: 501 });
        for earlier in [
            vec![original.clone()],
            vec![original, Some(BatchStatus::Dropped)],
        ] {
            let response = retry_after_handoffs(earlier, TxStatus::Dropped, None).await;
            assert_eq!(
                response,
                status_response(TxStatus::Finalized { height: 501 })
            );
        }

        // An earlier copy may still finalize after the retry was dropped.
        for report in [Some(BatchStatus::Accepted), None] {
            let earlier = vec![report, Some(BatchStatus::Dropped)];
            let response = retry_after_handoffs(earlier, TxStatus::Dropped, None).await;
            assert_eq!(response.0, StatusCode::ACCEPTED);
        }
    }

    #[tokio::test]
    async fn pinned_retry_combines_partial_reports_by_digest() {
        let [a, b, c] = std::array::from_fn(|i| {
            signed_transfer(i as u64 + 1, 0)
                .message_digest()
                .to_string()
        });
        let ab = BatchStatus::PartiallyFinalized {
            height: 7,
            included: vec![a.clone(), b.clone()],
            filtered: vec![c.clone()],
        };
        let bc = BatchStatus::PartiallyFinalized {
            height: 8,
            included: vec![b, c],
            filtered: vec![a],
        };
        let last = TxStatus::PartiallyFinalized {
            height: 8,
            included: 2,
            filtered: 1,
        };

        // A+B and B+C cover three payments. Two reports of B+C still miss A.
        let response = retry_after_handoffs(vec![Some(ab)], last, Some(bc.clone())).await;
        assert_eq!(response, status_response(TxStatus::Finalized { height: 8 }));
        let response = retry_after_handoffs(vec![Some(bc.clone())], last, Some(bc)).await;
        assert_eq!(response, status_response(last));
    }

    #[tokio::test]
    async fn single_view_terms_do_not_interrupt_a_pinned_batch() {
        let received = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let held = held_background_router(received.clone(), release.clone());
        let state = test_state(
            vec![mock_leader("00", spawn_mock_leader(held).await)],
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        let view_clock = state.view_clock.clone();

        let mut submission = tokio::spawn(submit_transactions(
            State(state),
            pinned_headers(),
            Bytes::from_static(b"not a codec batch"),
        ));
        tokio::time::timeout(Duration::from_secs(1), received.notified())
            .await
            .expect("the named leader should receive the batch");
        view_clock.current_round.send_replace(round(5));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut submission)
                .await
                .is_err(),
            "a view change must not release the pinned batch"
        );
        release.notify_one();
        let response = tokio::time::timeout(Duration::from_secs(1), submission)
            .await
            .expect("the pinned batch should resolve once the leader answers")
            .expect("submission task should not panic");

        assert_eq!(response, status_response(TxStatus::Finalized { height: 3 }));
    }

    #[tokio::test]
    async fn unpinned_returns_fast_finalized_response() {
        let slow = terminal_router(TxStatus::Dropped, Duration::from_millis(200), None);
        let finalized = terminal_router(TxStatus::Finalized { height: 9 }, Duration::ZERO, None);
        let slow = mock_leader("00", spawn_mock_leader(slow).await);
        let finalized = mock_leader("01", spawn_mock_leader(finalized).await);
        let state = test_state(
            vec![slow, finalized],
            Duration::from_millis(300),
            Duration::from_millis(400),
        );
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = tokio::time::timeout(
            Duration::from_millis(100),
            submit_transactions(State(state), HeaderMap::new(), body),
        )
        .await
        .expect("finalized response should not wait for other leaders");

        assert_eq!(response, status_response(TxStatus::Finalized { height: 9 }));
    }

    /// Answers every request with fixed evidence and records what it was asked.
    struct TestProver {
        evidence: Option<Vec<u8>>,
        requests: std::sync::Mutex<Vec<(u64, blake3::Digest)>>,
    }

    impl InclusionProver for TestProver {
        fn prove(
            &self,
            height: u64,
            digest: blake3::Digest,
        ) -> futures::future::BoxFuture<'_, Option<Vec<u8>>> {
            self.requests.lock().unwrap().push((height, digest));
            Box::pin(std::future::ready(self.evidence.clone()))
        }
    }

    #[tokio::test]
    async fn single_transaction_report_carries_this_nodes_evidence() {
        let transfer = signed_transfer(1, 0);
        let digest = *transfer.message_digest();
        let single: Bytes = vec![transfer.clone()].encode();
        let pair: Bytes = vec![transfer, signed_transfer(2, 0)].encode();
        let plain = r#"{"status":"finalized","height":9}"#;
        for (name, body, evidence, expected, asked) in [
            (
                "proven",
                single.clone(),
                Some(vec![0, 127, 255]),
                r#"{"status":"finalized","height":9,"evidence":"007fff"}"#,
                vec![(9, digest)],
            ),
            ("unproven", single, None, plain, vec![(9, digest)]),
            ("batch", pair, Some(vec![1]), plain, Vec::new()),
        ] {
            let finalized =
                terminal_router(TxStatus::Finalized { height: 9 }, Duration::ZERO, None);
            let prover = Arc::new(TestProver {
                evidence,
                requests: std::sync::Mutex::new(Vec::new()),
            });
            let mut state = test_state(
                vec![mock_leader("00", spawn_mock_leader(finalized).await)],
                Duration::from_millis(300),
                Duration::from_millis(400),
            );
            state.inclusion_prover = Some(prover.clone());

            let response = submit_transactions(State(state), HeaderMap::new(), body).await;

            assert_eq!(response, (StatusCode::OK, expected.to_owned()), "{name}");
            assert_eq!(*prover.requests.lock().unwrap(), asked, "{name}");
        }
    }

    #[tokio::test]
    async fn a_report_for_a_client_that_stopped_waiting_is_not_proven() {
        let completion = Arc::new(Notify::new());
        let finalized = terminal_router(
            TxStatus::Finalized { height: 9 },
            Duration::from_millis(50),
            Some(completion.clone()),
        );
        let prover = Arc::new(TestProver {
            evidence: Some(vec![1]),
            requests: std::sync::Mutex::new(Vec::new()),
        });
        let mut state = test_state(
            vec![mock_leader("00", spawn_mock_leader(finalized).await)],
            Duration::from_millis(5),
            Duration::from_millis(200),
        );
        state.inclusion_prover = Some(prover.clone());
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        // The leader's report arrives after the client has its answer.
        assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
        tokio::time::timeout(Duration::from_millis(200), completion.notified())
            .await
            .expect("owned request should complete after client timeout");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(prover.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unpinned_returns_dropped_only_after_all_leaders_drop() {
        let first = terminal_router(TxStatus::Dropped, Duration::ZERO, None);
        let second = terminal_router(TxStatus::Dropped, Duration::from_millis(20), None);
        let first = mock_leader("00", spawn_mock_leader(first).await);
        let second = mock_leader("01", spawn_mock_leader(second).await);
        let state = test_state(
            vec![first, second],
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        assert_eq!(response, status_response(TxStatus::Dropped));
    }

    #[tokio::test]
    async fn unpinned_dropped_waits_for_delayed_finalized() {
        let dropped = terminal_router(TxStatus::Dropped, Duration::ZERO, None);
        let finalized = terminal_router(
            TxStatus::Finalized { height: 11 },
            Duration::from_millis(30),
            None,
        );
        let dropped = mock_leader("00", spawn_mock_leader(dropped).await);
        let finalized = mock_leader("01", spawn_mock_leader(finalized).await);
        let state = test_state(
            vec![dropped, finalized],
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        assert_eq!(
            response,
            status_response(TxStatus::Finalized { height: 11 })
        );
    }

    #[tokio::test]
    async fn unpinned_timeout_returns_accepted_while_owned_request_completes() {
        let completion = Arc::new(Notify::new());
        let delayed = terminal_router(
            TxStatus::Dropped,
            Duration::from_millis(50),
            Some(completion.clone()),
        );
        let delayed = mock_leader("00", spawn_mock_leader(delayed).await);
        let state = test_state(
            vec![delayed],
            Duration::from_millis(5),
            Duration::from_millis(100),
        );
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
        tokio::time::timeout(Duration::from_millis(200), completion.notified())
            .await
            .expect("owned request should complete after client timeout");
    }

    #[tokio::test]
    async fn unpinned_partial_waits_for_all_leaders() {
        let completion = Arc::new(Notify::new());
        let partial = terminal_router(
            TxStatus::PartiallyFinalized {
                height: 12,
                included: 1,
                filtered: 1,
            },
            Duration::ZERO,
            None,
        );
        let dropped = terminal_router(
            TxStatus::Dropped,
            Duration::from_millis(30),
            Some(completion.clone()),
        );
        let partial = mock_leader("00", spawn_mock_leader(partial).await);
        let dropped = mock_leader("01", spawn_mock_leader(dropped).await);
        let state = test_state(
            vec![partial, dropped],
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        let body: Bytes = vec![signed_transfer(1, 0), signed_transfer(2, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        assert_eq!(
            response,
            status_response(TxStatus::PartiallyFinalized {
                height: 12,
                included: 1,
                filtered: 1,
            })
        );
        tokio::time::timeout(Duration::from_millis(10), completion.notified())
            .await
            .expect("partial result should wait for every leader");
    }

    #[tokio::test]
    async fn unpinned_single_transaction_fans_out_to_four_leaders() {
        let (leaders, requests) = counted_leaders(5, "/transactions").await;
        let state = test_state(
            leaders,
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        assert_eq!(response, status_response(TxStatus::Dropped));
        assert_eq!(request_counts(&requests), vec![0, 1, 1, 1, 1]);
    }

    #[tokio::test]
    async fn unpinned_multi_transaction_batch_fans_out_to_two_leaders() {
        let (leaders, requests) = counted_leaders(5, "/transactions").await;
        let state = test_state(
            leaders,
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        let body: Bytes = vec![signed_transfer(1, 0), signed_transfer(2, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        assert_eq!(response, status_response(TxStatus::Dropped));
        assert_eq!(request_counts(&requests), vec![0, 1, 1, 0, 0]);
    }

    #[tokio::test]
    async fn unpinned_rejection_does_not_resolve_an_uncertain_copy() {
        let rejected = Router::new().route(
            "/transactions",
            post(|| async { (StatusCode::BAD_REQUEST, String::new()) }),
        );
        let unresponsive = Router::new().route(
            "/transactions",
            post(|| async { std::future::pending::<(StatusCode, String)>().await }),
        );
        let rejected = mock_leader("00", spawn_mock_leader(rejected).await);
        let unresponsive = mock_leader("01", spawn_mock_leader(unresponsive).await);
        let state = test_state(
            vec![rejected, unresponsive],
            Duration::from_millis(50),
            Duration::from_millis(100),
        );
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
    }

    #[tokio::test]
    async fn unpinned_size_rejection_cannot_beat_finality() {
        let rejected = Router::new()
            .route(
                "/transactions",
                post(|_: Bytes| async { status_response(TxStatus::Dropped) }),
            )
            .layer(DefaultBodyLimit::max(1));
        let finalized = terminal_router(
            TxStatus::Finalized { height: 11 },
            Duration::from_millis(30),
            None,
        );
        let leaders = vec![
            mock_leader("00", spawn_mock_leader(rejected).await),
            mock_leader("01", spawn_mock_leader(finalized).await),
        ];
        let state = test_state(
            leaders,
            Duration::from_millis(200),
            Duration::from_millis(400),
        );
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = submit_transactions(State(state), HeaderMap::new(), body).await;

        assert_eq!(
            response,
            status_response(TxStatus::Finalized { height: 11 })
        );
    }

    #[tokio::test]
    async fn unpinned_unanimous_rejection_is_terminal() {
        for status in [StatusCode::BAD_REQUEST, StatusCode::PAYLOAD_TOO_LARGE] {
            let rejected = || {
                Router::new().route(
                    "/transactions",
                    post(move || async move { (status, String::new()) }),
                )
            };
            let leaders = vec![
                mock_leader("00", spawn_mock_leader(rejected()).await),
                mock_leader("01", spawn_mock_leader(rejected()).await),
            ];
            let state = test_state(
                leaders,
                Duration::from_millis(200),
                Duration::from_millis(400),
            );
            let body = vec![signed_transfer(1, 0)].encode();

            let response = submit_transactions(State(state), HeaderMap::new(), body).await;

            assert_eq!(response, (status, String::new()));
        }
    }

    #[tokio::test]
    async fn unpinned_dropped_and_uncertain_remains_pending() {
        for status in [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE] {
            let uncertain = Router::new().route(
                "/transactions",
                post(move || async move { (status, "not a terminal status") }),
            );
            let leaders = vec![
                mock_leader(
                    "00",
                    spawn_mock_leader(terminal_router(TxStatus::Dropped, Duration::ZERO, None))
                        .await,
                ),
                mock_leader("01", spawn_mock_leader(uncertain).await),
            ];
            let state = test_state(
                leaders,
                Duration::from_millis(200),
                Duration::from_millis(400),
            );
            let body = vec![signed_transfer(1, 0)].encode();

            let response = submit_transactions(State(state), HeaderMap::new(), body).await;

            assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
        }
    }

    #[tokio::test]
    async fn unpinned_partial_prefers_more_included_in_either_order() {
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
                    spawn_mock_leader(terminal_router(outcomes[0], Duration::ZERO, None)).await,
                ),
                mock_leader(
                    "01",
                    spawn_mock_leader(terminal_router(
                        outcomes[1],
                        Duration::from_millis(30),
                        None,
                    ))
                    .await,
                ),
            ];
            let state = test_state(
                leaders,
                Duration::from_millis(200),
                Duration::from_millis(400),
            );
            let body = (0..4)
                .map(|position| signed_transfer(1, position))
                .collect::<Vec<_>>()
                .encode();

            let response = submit_transactions(State(state), HeaderMap::new(), body).await;

            assert_eq!(response, status_response(preferred));
        }
    }

    #[tokio::test]
    async fn unpinned_bounds_owned_leader_waits() {
        let unresponsive = Router::new().route(
            "/transactions",
            post(|| async { std::future::pending::<(StatusCode, String)>().await }),
        );
        let unresponsive = mock_leader("00", spawn_mock_leader(unresponsive).await);
        let state = test_state(
            vec![unresponsive],
            Duration::from_millis(100),
            Duration::from_millis(15),
        );
        let body: Bytes = vec![signed_transfer(1, 0)].encode();

        let response = tokio::time::timeout(
            Duration::from_millis(50),
            submit_transactions(State(state), HeaderMap::new(), body),
        )
        .await
        .expect("owned leader wait should remain bounded");

        assert_eq!(response, (StatusCode::ACCEPTED, String::new()));
    }
}
