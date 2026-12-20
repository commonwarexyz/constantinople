//! Consensus-following transaction relayer.

use crate::{
    config::{RelayerConfig, RelayerLeaderConfig},
    evidence::InclusionProver,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderName, Method, StatusCode, header::CONTENT_TYPE},
    routing::{get, post},
};
use commonware_actor::Feedback;
use commonware_codec::{Decode, EncodeSize, RangeCfg, Read as _, ReadExt as _};
use commonware_consensus::{
    Epochable, Reporter, Viewable,
    types::{Epoch, Round, TermLength, View},
};
use commonware_cryptography::blake3;
use commonware_cryptography_blake3::Blake3;
use commonware_formatting::{from_hex, hex};
use commonware_parallel::Strategy;
use commonware_utils::Participant;
use constantinople_engine::types::EngineActivity;
use constantinople_mempool::webserver::{
    AccountReader, TxStatus, fetch_account, max_submission_request_bytes,
};
use constantinople_primitives::{
    SignedTransaction,
    epoch::{Identity, VoteTree},
};
use futures::{StreamExt, stream::FuturesUnordered};
use serde::Serialize;
use std::{
    cmp::Reverse,
    net::SocketAddr,
    sync::{Arc, OnceLock},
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

type Activity = EngineActivity<Identity, VoteTree>;
const INITIAL_ROUND: Round = Round::new(Epoch::zero(), View::zero());

#[derive(Clone)]
pub struct Observer {
    current_round: watch::Sender<Round>,
    certified_round: watch::Sender<Round>,
    term_length: TermLength,
}

#[derive(Clone)]
pub struct ViewClock {
    current_round: watch::Sender<Round>,
    /// The highest round with a notarization, certification or finalization.
    certified_round: watch::Sender<Round>,
    term_length: TermLength,
}

impl Observer {
    pub fn new(term_length: TermLength) -> (Self, ViewClock) {
        let (current_round, _) = watch::channel(INITIAL_ROUND);
        let (certified_round, _) = watch::channel(INITIAL_ROUND);
        (
            Self {
                current_round: current_round.clone(),
                certified_round: certified_round.clone(),
                term_length,
            },
            ViewClock {
                current_round,
                certified_round,
                term_length,
            },
        )
    }
}

impl Reporter for Observer {
    type Activity = Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Some(round) = certified_round(&activity) {
            advance(&self.certified_round, round);
        }
        advance(
            &self.current_round,
            activity_round(&activity, self.term_length),
        );
        Feedback::Ok
    }
}

fn advance(clock: &watch::Sender<Round>, round: Round) {
    clock.send_if_modified(|current| {
        if round <= *current {
            return false;
        }
        *current = round;
        true
    });
}

/// Simplex reports a certificate only once it is verified or assembled from
/// verified votes, including one replayed from its journal. A notarized
/// proposal shows its term's leader proposed and a quorum voted for it. One
/// vote shows neither.
fn certified_round(activity: &Activity) -> Option<Round> {
    matches!(
        activity,
        Activity::Notarization(_) | Activity::Certification(_) | Activity::Finalization(_)
    )
    .then(|| Round::new(activity.epoch(), activity.view()))
}

impl ViewClock {
    /// Returns the term containing the view after `round` once a certificate in
    /// that term shows its leader making progress.
    ///
    /// A term with no certificate yet may belong to a crashed leader that a
    /// nullification is about to abandon, so a stable stream must not latch it.
    fn progressing_term(&self, round: Round) -> Option<(Epoch, u64)> {
        let term = next_term(round, self.term_length);
        let certified = *self.certified_round.borrow();
        let certified_term = (
            certified.epoch(),
            certified.view().term_index(self.term_length),
        );
        (certified_term == term).then_some(term)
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
    pub macs: bool,
    pub local_macs: bool,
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
    macs: bool,
    local_macs: bool,
    max_batch_bytes: usize,
    account_reader: Arc<OnceLock<Arc<dyn AccountReader>>>,
    inclusion_prover: Option<Arc<dyn InclusionProver>>,
    view_clock: ViewClock,
    http: reqwest::Client,
    mac_http: reqwest::Client,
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
        macs: config.macs,
        local_macs: config.local_macs,
        max_batch_bytes: config.max_batch_bytes,
        account_reader: config.account_reader,
        inclusion_prover: config.inclusion_prover,
        view_clock: config.view_clock,
        http: reqwest::Client::builder()
            .connect_timeout(LEADER_CONNECT_TIMEOUT)
            .build()
            .expect("relayer HTTP client configuration is valid"),
        mac_http: mac_http_client(),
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

fn mac_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(LEADER_CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("MAC relayer HTTP client configuration is valid")
}

fn router<St: Strategy>(state: AppState<St>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([
            CONTENT_TYPE,
            HeaderName::from_static(TARGET_LEADER_HEADER),
            HeaderName::from_static(LEADER_FANOUT_HEADER),
        ]);

    let mut app = Router::new()
        .route(
            "/transactions",
            post(submit_transactions::<St>).layer(DefaultBodyLimit::max(max_request_bytes(
                state.max_batch_bytes,
            ))),
        )
        .route(
            "/account/{public_key}",
            get(fetch_account).with_state(state.account_reader.clone()),
        )
        .route("/health", get(health))
        .route("/ready", get(ready::<St>));
    if state.macs || state.local_macs {
        let validators = u32::try_from(state.leaders.len()).expect("validator count fits in u32");
        let limit =
            max_submission_request_bytes(state.max_batch_bytes, validators, state.local_macs);
        app = app.route("/mac-proposer", get(mac_proposer::<St>)).route(
            "/submissions",
            post(submit_tagged::<St>).layer(DefaultBodyLimit::max(limit)),
        );
    }
    app.layer(cors).with_state(state)
}

async fn submit_transactions<St: Strategy>(
    State(state): State<AppState<St>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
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
    let (body, (transactions, only)) = match decoded {
        Ok(decoded) => decoded,
        Err(status) => return (status, String::new()),
    };

    let fanout = if transactions == 1 {
        SINGLE_TRANSACTION_FANOUT
    } else {
        BATCH_FANOUT
    };

    // Evidence covers one transaction, so only a batch of one is proven.
    let provable = only.zip(state.inclusion_prover.clone());
    submit_to_public_leaders(&state, body, fanout, provable).await
}

async fn mac_proposer<St: Strategy>(State(state): State<AppState<St>>) -> RelayResponse {
    if state.leaders.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    }
    let term_length = state.view_clock.term_length;
    if term_length == TermLength::ONE {
        return (StatusCode::OK, "rotating".to_string());
    }
    let view = *state.view_clock.current_round.borrow();
    let Some(term) = state.view_clock.progressing_term(view) else {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    };
    let proposer = term_leader_index(term, state.leaders.len());
    (StatusCode::OK, proposer.to_string())
}

async fn submit_tagged<St: Strategy>(
    State(state): State<AppState<St>>,
    headers: HeaderMap,
    body: Bytes,
) -> RelayResponse {
    let Some((proposer, leader)) =
        named_proposer(&body).and_then(|id| state.leaders.get(id).map(|leader| (id, leader)))
    else {
        return (StatusCode::BAD_REQUEST, String::new());
    };
    let target = match single_header(&headers, TARGET_LEADER_HEADER) {
        Ok(target) if target.is_none_or(|id| id.eq_ignore_ascii_case(&leader.public_key)) => target,
        _ => return (StatusCode::BAD_REQUEST, String::new()),
    };
    if !matches!(
        single_header(&headers, LEADER_FANOUT_HEADER),
        Ok(None | Some("1"))
    ) {
        return (StatusCode::BAD_REQUEST, String::new());
    }

    let path = if target.is_some() {
        "/submissions/background"
    } else {
        "/submissions"
    };
    let term_length = state.view_clock.term_length;
    if term_length == TermLength::ONE {
        return forward_reply(&state.mac_http, leader, path, body).await;
    }

    let mut current_round = state.view_clock.current_round.subscribe();
    let view = *current_round.borrow_and_update();
    if view == INITIAL_ROUND {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    }
    let term = next_term(view, term_length);
    if term_leader_index(term, state.leaders.len()) != proposer {
        return (StatusCode::CONFLICT, String::new());
    }
    // The named leader's term has not shown progress. Holding the batch there
    // could strand it with a leader about to be skipped.
    if state.view_clock.progressing_term(view).is_none() {
        return (StatusCode::SERVICE_UNAVAILABLE, String::new());
    }
    tokio::select! {
        biased;
        _ = current_round.wait_for(|view| next_term(*view, term_length) != term) => {
            (StatusCode::CONFLICT, String::new())
        }
        response = forward_reply(&state.mac_http, leader, path, body) => response,
    }
}

/// The validator checks every submission names itself. The relayer only reads
/// the batch count and the first submission's proposer to select that validator.
fn named_proposer(body: &Bytes) -> Option<usize> {
    let mut buf = body.clone();
    usize::read_cfg(&mut buf, &RangeCfg::new(1..)).ok()?;
    Participant::read(&mut buf).ok().map(usize::from)
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let all = headers.get_all(name);
    let mut values = all.iter();
    let value = values
        .next()
        .map(|value| value.to_str())
        .transpose()
        .map_err(|_| ())?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(value)
}

async fn submit_to_pinned_leader<St: Strategy>(
    state: &AppState<St>,
    body: Bytes,
    target: &str,
) -> (StatusCode, String) {
    let Some(named) = leader_by_id(&state.leaders, target) else {
        return (StatusCode::BAD_REQUEST, String::new());
    };
    let term_length = state.view_clock.term_length;
    if term_length == TermLength::ONE {
        return forward_reply(&state.http, named, "/transactions/background", body).await;
    }

    // A pinned batch waits on one validator until it resolves. Under a term
    // longer than one view the named validator may not lead for a long time,
    // so the batch goes to the leader of the term containing the next view,
    // whatever validator the client named.
    //
    // If consensus leaves that term before the batch resolves, that leader may
    // never propose it. The relayer then stops waiting and answers 503, and
    // the client's retry reaches the leader of the new term.
    let mut current_round = state.view_clock.current_round.subscribe();
    let view = *current_round.borrow_and_update();
    let term = next_term(view, term_length);
    let leader = next_leaders(&state.leaders, view, term_length, 1).swap_remove(0);
    tokio::select! {
        response = forward_reply(&state.http, &leader, "/transactions/background", body) => response,
        Ok(_) = current_round.wait_for(|view| next_term(*view, term_length) != term) => {
            (StatusCode::SERVICE_UNAVAILABLE, String::new())
        }
    }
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

async fn forward_reply(
    http: &reqwest::Client,
    leader: &Leader,
    path: &str,
    body: Bytes,
) -> RelayResponse {
    let response = match http
        .post(format!("{}{path}", leader.url))
        .header("content-type", "application/octet-stream")
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, String::new()),
    };
    let status = response.status();
    response.text().await.map_or_else(
        |_| (StatusCode::SERVICE_UNAVAILABLE, String::new()),
        |body| (status, body),
    )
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
    if transactions.iter().any(SignedTransaction::is_mac) {
        return Err(StatusCode::BAD_REQUEST);
    }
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
    SignedTransaction::<Blake3>::WOTS_MIN_SIZE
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

const fn term_leader_index((epoch, term): (Epoch, u64), leaders: usize) -> usize {
    (epoch.get().wrapping_add(term) % leaders as u64) as usize
}

/// Follow the same rotation as the unshuffled Simplex round-robin elector.
fn next_leaders(
    leaders: &[Leader],
    round: Round,
    term_length: TermLength,
    fanout: usize,
) -> Vec<Leader> {
    if leaders.is_empty() {
        return Vec::new();
    }
    let first = term_leader_index(next_term(round, term_length), leaders.len());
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
    use axum::http::{HeaderValue, header::LOCATION};
    use commonware_codec::Encode as _;
    use commonware_consensus::{
        simplex::types::{
            Finalization, Finalize, Notarization, Notarize, Nullification, Nullify, Proposal,
        },
        types::{Epoch, Round},
    };
    use commonware_cryptography::Digest as _;
    use constantinople_engine::types::EngineCommitment;
    use constantinople_primitives::{
        epoch::{PrivateKey, VoteScheme},
        fixtures::{Committee, wallet},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    const DEFAULT_MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;
    const STABLE_TERM: TermLength = TermLength::new(std::num::NonZeroU32::new(1_000_000).unwrap());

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
        let recipient =
            constantinople_primitives::AccountKey::from_public_key(&wallet(seed + 1).public_key());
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
            macs: false,
            local_macs: false,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            account_reader: Arc::new(OnceLock::new()),
            inclusion_prover: None,
            view_clock,
            http: reqwest::Client::builder()
                .build()
                .expect("test HTTP client configuration is valid"),
            mac_http: mac_http_client(),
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

    /// Signals `received` when a submission arrives and answers it
    /// as finalized only once `release` is notified.
    fn held_submission_router(
        path: &'static str,
        received: Arc<Notify>,
        release: Arc<Notify>,
    ) -> Router {
        Router::new().route(
            path,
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

    type Payload = EngineCommitment<Blake3, Identity>;

    /// Simplex activity signed by a four-member committee for one epoch.
    struct Activities(Committee);

    impl Activities {
        fn new(epoch: u64) -> Self {
            Self(Committee::new(epoch))
        }

        fn round(&self, view: u64) -> Round {
            Round::new(Epoch::new(self.0.checkpoint.epoch), View::new(view))
        }

        fn proposal(&self, view: u64) -> Proposal<Payload> {
            Proposal::new(self.round(view), View::new(view - 1), Payload::EMPTY)
        }

        fn notarize(&self, view: u64) -> Activity {
            Activity::Notarize(Notarize::sign(&self.0.signers[0], self.proposal(view)).unwrap())
        }

        fn nullify(&self, view: u64) -> Activity {
            Activity::Nullify(
                Nullify::sign::<Payload>(&self.0.signers[0], self.round(view)).unwrap(),
            )
        }

        fn notarized(&self, view: u64) -> Notarization<VoteScheme, Payload> {
            let votes = self
                .0
                .signers
                .iter()
                .map(|signer| Notarize::sign(signer, self.proposal(view)).unwrap())
                .collect::<Vec<_>>();
            Notarization::from_notarizes(
                &self.0.signers[0],
                commonware_utils::non_empty![@&votes],
                &commonware_parallel::Sequential,
            )
            .unwrap()
        }

        fn notarization(&self, view: u64) -> Activity {
            Activity::Notarization(self.notarized(view))
        }

        fn certification(&self, view: u64) -> Activity {
            Activity::Certification(self.notarized(view))
        }

        fn finalization(&self, view: u64) -> Activity {
            let votes = self
                .0
                .signers
                .iter()
                .map(|signer| Finalize::sign(signer, self.proposal(view)).unwrap())
                .collect::<Vec<_>>();
            Activity::Finalization(
                Finalization::from_finalizes(
                    &self.0.signers[0],
                    commonware_utils::non_empty![@&votes],
                    &commonware_parallel::Sequential,
                )
                .unwrap(),
            )
        }

        fn nullification(&self, view: u64) -> Activity {
            let votes = self
                .0
                .signers
                .iter()
                .map(|signer| Nullify::sign::<Payload>(signer, self.round(view)).unwrap())
                .collect::<Vec<_>>();
            Activity::Nullification(
                Nullification::from_nullifies(
                    &self.0.signers[0],
                    commonware_utils::non_empty![@&votes],
                    &commonware_parallel::Sequential,
                )
                .unwrap(),
            )
        }
    }

    /// The first view of the second stable term.
    fn second_term_start() -> u64 {
        View::new(1).term_end(STABLE_TERM).get() + 1
    }

    // Relaying reads only the batch length and the first proposer's ordinal.
    fn tagged_batch(proposer: u32) -> Bytes {
        vec![Participant::new(proposer)].encode()
    }

    #[tokio::test]
    async fn mac_routes_are_disabled_in_signature_mode() {
        let mock = terminal_router(TxStatus::Finalized { height: 7 }, Duration::ZERO, None);
        let state = test_state(
            vec![mock_leader("00", spawn_mock_leader(mock).await)],
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let url = spawn_mock_leader(router(state)).await;
        let client = reqwest::Client::new();

        let proposer = client
            .get(format!("{url}/mac-proposer"))
            .send()
            .await
            .unwrap();
        assert_eq!(proposer.status(), StatusCode::NOT_FOUND);
        let tagged = client
            .post(format!("{url}/submissions"))
            .body(tagged_batch(0))
            .send()
            .await
            .unwrap();
        assert_eq!(tagged.status(), StatusCode::NOT_FOUND);

        let signed = client
            .post(format!("{url}/transactions"))
            .body(vec![signed_transfer(1, 0)].encode())
            .send()
            .await
            .unwrap();
        assert_eq!(signed.status(), StatusCode::OK);
        assert_eq!(
            signed.json::<TxStatus>().await.unwrap(),
            TxStatus::Finalized { height: 7 }
        );
    }

    #[tokio::test]
    async fn mac_routes_apply_the_deployment_body_limit() {
        for local_macs in [false, true] {
            let (mut leaders, requests) = counted_leaders(1, "/submissions").await;
            leaders.extend((1..50).map(|ordinal| leader(&format!("{ordinal:02x}"))));
            let mut state = test_state(leaders, Duration::from_secs(1), Duration::from_secs(1));
            state.macs = !local_macs;
            state.local_macs = local_macs;
            let budget = 81 + constantinople_primitives::approval::MIN_RESERVATION;
            state.max_batch_bytes = budget;
            let limit = max_submission_request_bytes(budget, 50, local_macs);
            let url = spawn_mock_leader(router(state)).await;
            let client = reqwest::Client::new();
            for (size, expected) in [
                (limit, StatusCode::OK),
                (limit + 1, StatusCode::PAYLOAD_TOO_LARGE),
            ] {
                let mut body = tagged_batch(0).to_vec();
                body.resize(size, 0);
                let response = client
                    .post(format!("{url}/submissions"))
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
            }
            let response = client
                .post(format!("{url}/transactions"))
                .body(vec![0; max_request_bytes(budget) + 1])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(request_counts(&requests), [1]);
        }
    }

    #[tokio::test]
    async fn rotating_mac_uses_only_the_pinned_proposer_and_rejects_invalid_routing() {
        let (leaders, requests) = counted_leaders(3, "/submissions/background").await;
        let mut state = test_state(leaders, Duration::from_secs(1), Duration::from_secs(1));
        state.macs = true;
        let url = spawn_mock_leader(router(state)).await;
        let client = reqwest::Client::new();
        let proposer = client
            .get(format!("{url}/mac-proposer"))
            .send()
            .await
            .unwrap();
        assert_eq!(proposer.status(), StatusCode::OK);
        assert_eq!(proposer.text().await.unwrap(), "rotating");

        let submit = |headers, body| {
            client
                .post(format!("{url}/submissions"))
                .headers(headers)
                .body(body)
                .send()
        };
        let response = submit(pinned_headers(), tagged_batch(0)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let mut unknown = pinned_headers();
        unknown.insert(TARGET_LEADER_HEADER, HeaderValue::from_static("ff"));
        let mut duplicate_target = pinned_headers();
        duplicate_target.append(TARGET_LEADER_HEADER, HeaderValue::from_static("00"));
        let mut malformed_target = pinned_headers();
        malformed_target.insert(
            TARGET_LEADER_HEADER,
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        let mut duplicate_fanout = pinned_headers();
        duplicate_fanout.append(LEADER_FANOUT_HEADER, HeaderValue::from_static("1"));
        let mut malformed_fanout = pinned_headers();
        malformed_fanout.insert(LEADER_FANOUT_HEADER, HeaderValue::from_static("1, 1"));
        let mut fanout = pinned_headers();
        fanout.insert(LEADER_FANOUT_HEADER, HeaderValue::from_static("2"));
        for (headers, body) in [
            (unknown, tagged_batch(0)),
            (duplicate_target, tagged_batch(0)),
            (malformed_target, tagged_batch(0)),
            (duplicate_fanout, tagged_batch(0)),
            (malformed_fanout, tagged_batch(0)),
            (fanout, tagged_batch(0)),
            (pinned_headers(), tagged_batch(1)),
            (pinned_headers(), tagged_batch(3)),
            (pinned_headers(), Bytes::from_static(&[0])),
        ] {
            let response = submit(headers, body).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        assert_eq!(request_counts(&requests), [1, 0, 0]);
    }

    #[tokio::test]
    async fn stable_mac_waits_for_progress_and_conflicts_on_term_change() {
        let activities = Activities::new(0);
        let (mut leaders, requests) = counted_leaders(3, "/submissions/background").await;
        let received = Arc::new(Notify::new());
        let held = held_submission_router(
            "/submissions/background",
            received.clone(),
            Arc::new(Notify::new()),
        );
        leaders[1] = mock_leader("01", spawn_mock_leader(held).await);
        let mut state = test_state(leaders, Duration::from_secs(1), Duration::from_secs(1));
        let (mut observer, view_clock) = Observer::new(STABLE_TERM);
        state.view_clock = view_clock;
        state.macs = true;
        let url = spawn_mock_leader(router(state)).await;
        let client = reqwest::Client::new();
        let get_proposer = || client.get(format!("{url}/mac-proposer")).send();
        let submit = |proposer, identity| {
            client
                .post(format!("{url}/submissions"))
                .header(TARGET_LEADER_HEADER, identity)
                .body(tagged_batch(proposer))
                .send()
        };
        assert_eq!(
            get_proposer().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // Votes in term 1 do not show its leader proposing, so neither the
        // proposer nor a submission naming it is exposed yet.
        let _ = observer.report(activities.nullify(1));
        let _ = observer.report(activities.notarize(1));
        assert_eq!(
            get_proposer().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            submit(1, "01").await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let _ = observer.report(activities.notarization(1));
        assert_eq!(get_proposer().await.unwrap().text().await.unwrap(), "1");

        let pending = tokio::spawn(submit(1, "01"));
        tokio::time::timeout(Duration::from_secs(1), received.notified())
            .await
            .expect("pinned stable MAC should reach its proposer through the background lane");
        let _ = observer.report(activities.nullification(2));
        let response = tokio::time::timeout(Duration::from_secs(1), pending)
            .await
            .expect("leaving the term should end the relayer wait")
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        // Term 2 has not shown progress. The old proposer still conflicts
        // rather than being redirected, and the new one is not exposed.
        assert_eq!(
            get_proposer().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            submit(1, "01").await.unwrap().status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            submit(2, "02").await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(request_counts(&requests), [0, 0, 0]);

        let _ = observer.report(activities.notarization(second_term_start()));
        assert_eq!(get_proposer().await.unwrap().text().await.unwrap(), "2");
        assert_eq!(
            submit(1, "01").await.unwrap().status(),
            StatusCode::CONFLICT
        );
        assert_eq!(submit(2, "02").await.unwrap().status(), StatusCode::OK);
        assert_eq!(request_counts(&requests), [0, 0, 1]);
    }

    #[tokio::test]
    async fn mac_does_not_follow_an_upstream_redirect() {
        let (mut leaders, requests) = counted_leaders(2, "/submissions/background").await;
        let redirect = format!("{}/submissions/background", leaders[1].url);
        let mock = Router::new().route(
            "/submissions/background",
            post(move || async move { (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, redirect)]) }),
        );
        leaders[0] = mock_leader("00", spawn_mock_leader(mock).await);
        let state = test_state(leaders, Duration::from_secs(1), Duration::from_secs(1));

        let response = submit_tagged(State(state), pinned_headers(), tagged_batch(0)).await;

        assert_eq!(response.0, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(request_counts(&requests), [0, 0]);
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
    fn signature_batch_rejects_mac_rows_even_when_openings_cover_the_size_bound() {
        use constantinople_primitives::{
            AccountKey, Sealable as _, Transaction, TransactionPublicKey,
        };
        let sender = TransactionPublicKey::x25519([7; 32].into());
        let recipient = AccountKey::from_public_key(&sender);
        let payment = Transaction::mac(sender, recipient, core::num::NonZeroU64::MIN, 0);
        let mut rows = vec![signed_transfer(1, 0); 4];
        rows.push(SignedTransaction::new_mac(
            payment.seal(&mut Blake3::default()),
        ));
        let body = rows.encode();
        assert!(max_transaction_count(body.len()).unwrap() >= rows.len());
        assert_eq!(
            decode_batch(&body, DEFAULT_MAX_BATCH_BYTES),
            Err(StatusCode::BAD_REQUEST)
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
    fn stable_term_is_ready_only_after_certified_progress() {
        let activities = Activities::new(0);
        let term_two = second_term_start();
        assert_eq!(View::new(term_two - 1).term_index(STABLE_TERM), 1);
        assert_eq!(View::new(term_two).term_index(STABLE_TERM), 2);

        let (mut observer, view_clock) = Observer::new(STABLE_TERM);
        let ready = || view_clock.progressing_term(*view_clock.current_round.borrow());
        assert_eq!(ready(), None);

        // Votes advance the clock without showing the leader proposing.
        let _ = observer.report(activities.nullify(1));
        let _ = observer.report(activities.notarize(1));
        let _ = observer.report(activities.nullify(2));
        assert_eq!(*view_clock.current_round.borrow(), round(2));
        assert_eq!(ready(), None);

        // Term 1 is abandoned before it makes progress. A view can be both
        // notarized and nullified, and the late notarization does not revive it.
        let _ = observer.report(activities.nullification(2));
        let _ = observer.report(activities.notarization(1));
        assert_eq!(ready(), None);

        // The new term needs a certificate of its own.
        let _ = observer.report(activities.notarize(term_two));
        assert_eq!(ready(), None);
        let _ = observer.report(activities.notarization(term_two));
        assert_eq!(ready(), Some((Epoch::zero(), 2)));
        assert_eq!(term_leader_index((Epoch::zero(), 2), 3), 2);

        // A late certificate from the abandoned term does not move readiness back.
        let _ = observer.report(activities.finalization(1));
        assert_eq!(ready(), Some((Epoch::zero(), 2)));

        // A new epoch restarts the terms and needs its own certificate.
        let next_epoch = Activities::new(1);
        let _ = observer.report(next_epoch.notarize(1));
        assert_eq!(ready(), None);
        let _ = observer.report(next_epoch.notarization(1));
        assert_eq!(ready(), Some((Epoch::new(1), 1)));
    }

    #[test]
    fn each_certificate_kind_shows_term_progress() {
        let activities = Activities::new(0);
        for certificate in [
            activities.notarization(3),
            activities.certification(3),
            activities.finalization(3),
        ] {
            let (mut observer, view_clock) = Observer::new(STABLE_TERM);
            let ready = || view_clock.progressing_term(*view_clock.current_round.borrow());
            let _ = observer.report(activities.notarize(3));
            let _ = observer.report(activities.nullify(4));
            assert_eq!(ready(), None);
            let _ = observer.report(certificate);
            assert_eq!(ready(), Some((Epoch::zero(), 1)));
        }
    }

    #[test]
    fn nullification_advances_to_the_next_term_leader() {
        let leaders = vec![leader("00"), leader("01"), leader("02")];
        let activities = Activities::new(0);

        for (term_length, expected) in [(TermLength::ONE, "01"), (STABLE_TERM, "02")] {
            let (mut observer, view_clock) = Observer::new(term_length);
            let _ = observer.report(activities.nullification(3));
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
    async fn pinned_batch_is_released_when_its_term_ends() {
        for nullify in [true, false] {
            let (mut leaders, requests) = counted_leaders(3, "/transactions/background").await;
            let received = Arc::new(Notify::new());
            let held = held_submission_router(
                "/transactions/background",
                received.clone(),
                Arc::new(Notify::new()),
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

            let submission = tokio::spawn(submit_transactions(
                State(state.clone()),
                pinned_headers(),
                body.clone(),
            ));
            tokio::time::timeout(Duration::from_secs(1), received.notified())
                .await
                .expect("the first-term leader should receive the batch");
            if nullify {
                let _ = observer.report(Activities::new(0).nullification(3));
            } else {
                view_clock
                    .current_round
                    .send_replace(round(STABLE_TERM.get()));
            }
            let response = tokio::time::timeout(Duration::from_secs(1), submission)
                .await
                .expect("leaving the term should release the pinned batch")
                .expect("submission task should not panic");
            assert_eq!(response, (StatusCode::SERVICE_UNAVAILABLE, String::new()));

            let response = submit_transactions(State(state), pinned_headers(), body).await;

            assert_eq!(response, status_response(TxStatus::Dropped));
            assert_eq!(
                request_counts(&requests),
                vec![0, 0, 1],
                "nullify {nullify}"
            );
        }
    }

    #[tokio::test]
    async fn single_view_terms_do_not_interrupt_a_pinned_batch() {
        let received = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let held = held_submission_router(
            "/transactions/background",
            received.clone(),
            release.clone(),
        );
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
