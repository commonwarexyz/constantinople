//! Collect transaction reports independently of WOTS+C consensus votes.
//!
//! The HTTP handler hands off only channel-authenticated, admitted batches.
//! In the default path voters authorize batches before block construction.
//! In the coded path voters join private columns to reconstructed proposals.
//! Both paths use the same durable, single-writer voter.

mod coded;
mod dispersal;
mod voter;

use crate::run::CriticalTask;
use axum::http::StatusCode;
use bytes::{Buf as _, BytesMut};
use commonware_codec::{DecodeExt, Encode, EncodeSize, RangeCfg, Read, ReadExt, Write};
use commonware_cryptography_blake3::Blake3;
use commonware_formatting::hex;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{
    IoBuf, IoBufs,
    buffer::paged::CacheRef,
    telemetry::metrics::{Counter, Gauge, Histogram, MetricsExt as _, histogram::Buckets},
};
use commonware_storage::Context;
use commonware_utils::{
    NZU16, NZU64, NZUsize, Participant,
    ordered::{Quorum, Set},
    sync::Mutex,
};
use constantinople_auth::{
    PrivateKey, Tags, VerdictsConfig,
    approval::{Certificate, Committee, Id, MAX_BATCH, Secret, Vote, subject},
    local::{COLUMN_BITS, Node, QUORUM, VALIDATORS, store::AdmissionLog},
    tag_bits,
};
use constantinople_mempool::webserver::{Admission, Authorizer, LocalAdmission};
use constantinople_primitives::{SignedTransaction, approval, epoch::Identity};
use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore, mpsc},
    time::{Instant, timeout_at},
};
use voter::Voter;

pub const CHANNEL: u64 = 8;

const COLUMN: u8 = 0;
const RESPONSE: u8 = 1;
const RETRY: Duration = Duration::from_secs(1);
const WAIT: Duration = Duration::from_secs(8);
const MAX_IN_FLIGHT: usize = 512;
const GROUP_SIZE: usize = 16;

type Transaction = SignedTransaction<Blake3>;
type Upload = Vec<(Transaction, Tags)>;

pub struct Setup {
    pub coded: bool,
    pub me: Participant,
    pub peers: Set<Identity>,
    pub secret: PrivateKey,
    pub signer: Secret,
    pub local: Option<Arc<Node>>,
    pub committee: Arc<Committee>,
    pub partition: String,
    pub key_cache_size: std::num::NonZeroUsize,
    pub admission_slots: std::num::NonZeroU16,
    pub transaction_budget: usize,
}

struct Request {
    proposer: Participant,
    transactions: Arc<Vec<Transaction>>,
    fields: Tags,
}

impl Request {
    /// The caller removed the column discriminator and authenticated the sender.
    fn decode(proposer: Participant, mut buf: IoBuf) -> Option<Self> {
        let count = usize::read_cfg(&mut buf, &RangeCfg::new(1..=MAX_BATCH)).ok()?;
        if buf.remaining() < count * Transaction::MIN_SIZE {
            return None;
        }
        let mut transactions = Vec::with_capacity(count);
        for _ in 0..count {
            let tx = Transaction::read(&mut buf).ok()?;
            if !tx.is_mac() {
                return None;
            }
            transactions.push(tx);
        }
        let bits = if transactions[0].is_local_mac() {
            COLUMN_BITS
        } else {
            tag_bits(VALIDATORS as u32)
        };
        let fields = Tags::read_cfg(&mut buf, &(bits, RangeCfg::new(count..=count))).ok()?;
        if buf.has_remaining() {
            return None;
        }
        Some(Self {
            proposer,
            transactions: Arc::new(transactions),
            fields,
        })
    }
}

/// Only one active collector for the same ordered batch. Replaying a timed-out
/// request is safe because the individual voter decisions are durable.
#[derive(Clone, Default)]
struct Pending(Arc<Mutex<HashMap<Id, Mailbox>>>);

struct Mailbox {
    seen: u64,
    votes: mpsc::Sender<Vote>,
}

struct Collection {
    id: Id,
    pending: Pending,
    votes: mpsc::Receiver<Vote>,
}

impl Drop for Collection {
    fn drop(&mut self) {
        self.pending.0.lock().remove(&self.id);
    }
}

impl Pending {
    fn register(&self, id: Id) -> Option<Collection> {
        let mut map = self.0.lock();
        let Entry::Vacant(slot) = map.entry(id) else {
            return None;
        };
        let (sender, votes) = mpsc::channel(VALIDATORS);
        slot.insert(Mailbox {
            seen: 0,
            votes: sender,
        });
        Some(Collection {
            id,
            pending: self.clone(),
            votes,
        })
    }

    fn deliver(&self, peer: Participant, id: &Id, vote: Vote) {
        if vote.signer != peer {
            return;
        }
        let mut map = self.0.lock();
        let Some(waiter) = map.get_mut(id) else {
            return;
        };
        let bit = 1u64 << peer.get();
        if waiter.seen & bit == 0 {
            waiter.seen |= bit;
            // One slot per authenticated peer, at most one reply each.
            let _ = waiter.votes.try_send(vote);
        }
    }
}

/// A shared backing buffer for the transaction list and one private column per voter.
struct Broadcast {
    id: Id,
    transactions: Vec<Transaction>,
    common: IoBuf,
    columns: Vec<IoBuf>,
}

impl Broadcast {
    fn prepare(
        rows: Upload,
        me: Participant,
        committee: &Committee,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let count = rows.len();
        if !(1..=MAX_BATCH).contains(&count) {
            return None;
        }
        let local = rows[0].0.is_local_mac();
        let width = if local {
            COLUMN_BITS
        } else {
            tag_bits(VALIDATORS as u32)
        };
        if !committee.supports(local)
            || rows.iter().any(|(tx, tags)| {
                !tx.is_mac()
                    || tx.is_local_mac() != local
                    || tags.len() != VALIDATORS
                    || tags.bits() != width
            })
        {
            return None;
        }
        let (transactions, fields): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        let digests: Vec<_> = transactions
            .iter()
            .map(|tx| tx.message_digest().0)
            .collect();
        let id = subject(committee.network(), me, local, &digests);
        let mut common = BytesMut::with_capacity(1 + transactions.encode_size());
        COLUMN.write(&mut common);
        transactions.write(&mut common);
        let columns = strategy.map_collect_vec_with_multiplier(0..VALIDATORS, count, |i| {
            let mut column = Tags::with_capacity(width, count);
            for tags in &fields {
                column.push(&tags.get(i).expect("checked committee width"));
            }
            IoBuf::from(column.encode())
        });
        Some(Self {
            id,
            transactions,
            common: common.into(),
            columns,
        })
    }

    fn message(&self, index: usize) -> IoBufs {
        [self.common.clone(), self.columns[index].clone()].into()
    }
}

/// A busy proposer may have hundreds of requests in flight. Keep a FIFO
/// per authenticated peer and serve one entry per turn. Even when the
/// shared allowance is spent, an idle peer can enqueue its first request.
struct Columns {
    by_peer: [VecDeque<IoBuf>; VALIDATORS],
    ready: VecDeque<Participant>,
    len: usize,
    shared: usize,
}

impl Columns {
    fn new(shared: usize) -> Self {
        Self {
            by_peer: std::array::from_fn(|_| VecDeque::new()),
            ready: VecDeque::with_capacity(VALIDATORS),
            len: 0,
            shared,
        }
    }

    fn push(&mut self, peer: Participant, bytes: IoBuf) -> bool {
        let queue = &mut self.by_peer[usize::from(peer)];
        if queue.is_empty() {
            self.ready.push_back(peer);
        } else if self.len >= self.shared || queue.len() >= MAX_IN_FLIGHT {
            return false;
        }
        queue.push_back(bytes);
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<(Participant, IoBuf)> {
        let peer = self.ready.pop_front()?;
        let queue = &mut self.by_peer[usize::from(peer)];
        let bytes = queue.pop_front().expect("only nonempty queues are ready");
        if !queue.is_empty() {
            self.ready.push_back(peer);
        }
        self.len -= 1;
        Some((peer, bytes))
    }
}

struct Inbox {
    columns: Mutex<Columns>,
    available: Notify,
    dropped: Counter,
    depth: Gauge,
}

impl Inbox {
    fn submit(&self, peer: Participant, bytes: IoBuf) {
        let mut queue = self.columns.lock();
        if !queue.push(peer, bytes) {
            self.dropped.inc();
            return;
        }
        self.depth.set(queue.len as i64);
        let wake = queue.len == 1;
        drop(queue);
        if wake {
            self.available.notify_one();
        }
    }

    /// There is one consumer. Notify retains a permit if a producer races
    /// with the transition from checking the queue to awaiting a wakeup.
    async fn next(&self) -> Vec<(Participant, IoBuf)> {
        loop {
            {
                let mut queue = self.columns.lock();
                if queue.len != 0 {
                    let n = GROUP_SIZE.min(queue.len);
                    let group = (0..n).filter_map(|_| queue.pop()).collect();
                    self.depth.set(queue.len as i64);
                    return group;
                }
            }
            self.available.notified().await;
        }
    }
}

struct Proposer<S, St> {
    me: Participant,
    peers: Set<Identity>,
    sender: S,
    committee: Arc<Committee>,
    pending: Pending,
    inbox: Arc<Inbox>,
    strategy: St,
    limit: Semaphore,
    transaction_budget: usize,
    quorum_duration: Histogram,
    resends: Counter,
    timeouts: Counter,
    transport: dispersal::Metrics,
}

impl<S: Sender<Name = Identity>, St: Strategy> Proposer<S, St> {
    async fn authorize(&self, rows: Upload) -> Result<Vec<Transaction>, StatusCode> {
        let _slot = self
            .limit
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let me = self.me;
        let committee = self.committee.clone();
        let batch = self
            .strategy
            .spawn(rows.len() * VALIDATORS, move |strategy| {
                Broadcast::prepare(rows, me, &committee, &strategy)
            })
            .await
            .ok_or(StatusCode::BAD_REQUEST)?;
        let id = batch.id;
        let mut collection = self
            .pending
            .register(id)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let mut sender = self.sender.clone();
        let mut votes = Vec::with_capacity(QUORUM);
        let mut received = 0u64;
        let started = Instant::now();
        let deadline = started + WAIT;
        let field_prefix = dispersal::distribute(
            me,
            batch.common.slice(1..),
            &self.peers,
            &mut sender,
            &self.transport,
        );
        let mut first = true;
        while Instant::now() < deadline {
            for (index, peer) in self.peers.iter().enumerate() {
                if received & (1u64 << index) != 0 {
                    continue;
                }
                if !first {
                    self.resends.inc();
                }
                if index == usize::from(me) {
                    // Apply exactly the same decoder and first-score rule locally.
                    let mut bytes = batch.message(index).coalesce();
                    bytes.advance(1);
                    self.inbox.submit(me, bytes);
                } else {
                    let wire = if first {
                        [field_prefix.clone(), batch.columns[index].clone()].into()
                    } else {
                        batch.message(index)
                    };
                    self.transport
                        .send(&mut sender, Recipients::One(peer.clone()), wire, false);
                }
            }
            first = false;
            let retry = deadline.min(Instant::now() + RETRY);
            while votes.len() < QUORUM {
                let mut candidates = Vec::with_capacity(QUORUM - votes.len());
                while candidates.len() + votes.len() < QUORUM {
                    let Ok(Some(vote)) = timeout_at(retry, collection.votes.recv()).await else {
                        break;
                    };
                    received |= 1u64 << vote.signer.get();
                    candidates.push(vote);
                }
                if candidates.is_empty() {
                    break;
                }
                // Verify in parallel. A malformed response consumes one peer's
                // slot, but cannot suppress a quorum of other valid responses.
                let committee = self.committee.clone();
                let checked = self
                    .strategy
                    .spawn(candidates.len(), move |strategy| {
                        strategy
                            .map_collect_vec(candidates, |vote| vote.authenticate(&committee, &id))
                    })
                    .await;
                votes.extend(checked.into_iter().flatten());
            }
            if votes.len() == QUORUM {
                self.quorum_duration
                    .observe(started.elapsed().as_secs_f64());
                let cert = Certificate::from_verified(votes).expect("one valid vote per identity");
                let cost = batch.transactions.len() * Transaction::MIN_SIZE
                    + approval::full_reservation(&cert);
                if cost > self.transaction_budget {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                return self
                    .strategy
                    .spawn(batch.transactions.len(), move |_| {
                        approval::authorize(batch.transactions, cert)
                    })
                    .await
                    .ok_or(StatusCode::BAD_REQUEST);
            }
        }
        self.timeouts.inc();
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }
}

#[allow(clippy::too_many_arguments)]
async fn receive<S: Sender<Name = Identity>>(
    mut receiver: impl Receiver<Name = Identity>,
    peers: Set<Identity>,
    pending: Pending,
    inbox: Arc<Inbox>,
    me: Participant,
    mut sender: S,
    transport: dispersal::Metrics,
    network: Option<coded::Network<S>>,
) {
    let mut parts = dispersal::Parts::default();
    while let Ok((peer, mut bytes)) = receiver.recv().await {
        let Some(peer) = peers.index(&peer) else {
            continue;
        };
        match u8::read(&mut bytes) {
            Ok(kind @ (coded::COLUMN | coded::REPORT | coded::GET_COLUMN | coded::GET_REPORT)) => {
                if let Some(network) = &network {
                    network.receive(peer, kind, bytes);
                }
            }
            Ok(COLUMN) => {
                // A full queue drops an unanswered request, never a decision.
                // Requests include at most one 81-byte transfer and 96 bits of
                // voter data per position, plus two bounded length prefixes.
                if bytes.remaining() <= MAX_BATCH * (Transaction::MIN_SIZE + 12) + 10 {
                    inbox.submit(peer, bytes);
                }
            }
            Ok(kind @ (dispersal::BODY | dispersal::FIELD)) => {
                if let Some(joined) = parts.receive(me, peer, kind, bytes, &transport) {
                    inbox.submit(
                        joined.proposer,
                        joined.deliver(me, &peers, &mut sender, &transport),
                    );
                }
            }
            Ok(RESPONSE) => {
                let Ok(id) = Id::read(&mut bytes) else {
                    continue;
                };
                // A canonical vote on MAX_BATCH rows fits even when dense.
                if bytes.remaining() > Vote::MAX_BATCH_ENCODED_SIZE
                    || !pending.0.lock().contains_key(&id)
                {
                    continue;
                }
                if let Ok(vote) = Vote::decode(bytes) {
                    pending.deliver(peer, &id, vote);
                }
            }
            _ => {}
        }
    }
}

struct Responder<E: Context, S, St> {
    voter: Voter<E>,
    report_duration: Histogram,
    report_batches: Counter,
    response_rejections: Counter,
    score_count: Gauge,
    signer: Arc<Secret>,
    strategy: St,
    me: Participant,
    peers: Set<Identity>,
    pending: Pending,
    sender: S,
}

impl<E: Context, S: Sender<Name = Identity>, St: Strategy> Responder<E, S, St> {
    async fn run(mut self, inbox: Arc<Inbox>, mut coded: Option<coded::Writer<S>>) {
        loop {
            let inputs = tokio::select! {
                jobs = coded::Writer::next(&mut coded) => {
                    self.answer_block(jobs, &coded.as_ref().expect("coded work has a writer").net).await;
                    continue;
                }
                inputs = inbox.next() => inputs,
            };
            let requests = self
                .strategy
                .spawn(inputs.len(), move |strategy| {
                    strategy.map_collect_vec(inputs, |(peer, buf)| Request::decode(peer, buf))
                })
                .await;
            let requests: Vec<_> = requests.into_iter().flatten().collect();
            let targets: Vec<_> = requests.iter().map(|request| request.proposer).collect();
            // One writer owns both journals. Neither HTTP cancellation nor
            // advancing the consensus view can interrupt a score commit.
            let start = Instant::now();
            let reports = self.voter.reports(requests, &self.strategy).await;
            self.report_duration.observe(start.elapsed().as_secs_f64());
            self.report_batches.inc_by(reports.len() as u64);
            self.score_count.set(self.voter.score_count() as i64);
            let signer = self.signer.clone();
            let me = self.me;
            let votes = self
                .strategy
                .spawn(reports.len(), move |strategy| {
                    strategy.map_collect_vec(reports, |result| {
                        result.map(|(id, report)| (id, Vote::sign(&signer, me, &id, report)))
                    })
                })
                .await;
            for (target, vote) in targets.into_iter().zip(votes) {
                let Some((id, vote)) = vote else { continue };
                if target == me {
                    self.pending.deliver(me, &id, vote);
                } else {
                    let mut message = BytesMut::with_capacity(1 + id.len() + vote.encode_size());
                    RESPONSE.write(&mut message);
                    id.write(&mut message);
                    vote.write(&mut message);
                    let peer = self.peers[usize::from(target)].clone();
                    if self
                        .sender
                        .send(Recipients::One(peer), message.freeze(), true)
                        .is_empty()
                    {
                        self.response_rejections.inc();
                    }
                }
            }
        }
    }

    async fn answer_block(&mut self, jobs: Vec<coded::Work>, net: &coded::Network<S>) {
        let (binding, requests): (Vec<_>, Vec<_>) = jobs
            .into_iter()
            .map(|job| ((job.id, job.batch), job.request))
            .unzip();
        let start = Instant::now();
        let reports = self.voter.block_reports(requests, &self.strategy).await;
        self.report_duration.observe(start.elapsed().as_secs_f64());
        self.report_batches.inc_by(reports.len() as u64);
        self.score_count.set(self.voter.score_count() as i64);
        let signer = self.signer.clone();
        let me = self.me;
        let inputs: Vec<_> = binding.into_iter().zip(reports).collect();
        let votes = self
            .strategy
            .spawn(inputs.len(), move |st| {
                st.map_collect_vec(inputs, |((id, expected), report)| {
                    let (batch, report) = report?;
                    // The voter independently recomputes the ordered batch from
                    // the rows evaluated at each column position.
                    (batch == expected).then(|| (id, Vote::sign_coded(&signer, me, &id, report)))
                })
            })
            .await;
        for (id, vote) in votes.into_iter().flatten() {
            net.multicast(id, vote);
        }
    }
}

/// Open all durable state before allowing any client or voter requests.
pub async fn open<E, S, R, St>(
    context: E,
    setup: Setup,
    (sender, receiver): (S, R),
    strategy: St,
) -> (
    Admission,
    Authorizer<Blake3>,
    Option<constantinople_engine::MacGate<Blake3, Identity>>,
    CriticalTask,
)
where
    E: Context,
    S: Sender<Name = Identity>,
    R: Receiver<Name = Identity>,
    St: Strategy,
{
    let Setup {
        coded,
        me,
        peers,
        secret,
        signer,
        local,
        committee,
        partition,
        key_cache_size,
        admission_slots,
        transaction_budget,
    } = setup;
    assert_eq!(peers.len(), VALIDATORS);
    let voter = Voter::open(
        context.child("voter"),
        me,
        secret.clone(),
        local.clone(),
        committee.clone(),
        &partition,
        key_cache_size,
    )
    .await;
    let local_mac = if let Some(node) = local {
        let writer = context.child("admission");
        let log = AdmissionLog::init(
            writer.child("decisions"),
            VerdictsConfig {
                partition: format!(
                    "{partition}_local_admission_{}_{}",
                    hex(node.network().as_bytes()),
                    me.get()
                ),
                items_per_blob: NZU64!(1_048_576),
                page_cache: CacheRef::new(NZU16!(8192), NZUsize!(512)),
                write_buffer: NZUsize!(1024 * 1024),
                replay_buffer: NZUsize!(8 * 1024 * 1024),
            },
        )
        .await
        .expect("local admission log must open");
        Some(LocalAdmission::with_slots(
            writer,
            node,
            log,
            admission_slots,
        ))
    } else {
        None
    };
    let admission = Admission {
        validator: me,
        validators: VALIDATORS as u32,
        secret,
        key_cache_size,
        mac_enabled: committee.supports(false),
        local_mac,
    };
    // Retain at least a transport mailbox of work plus the local producer's
    // share. Queue exhaustion is visible, and the sender retries on silence.
    let inbox = Arc::new(Inbox {
        columns: Mutex::new(Columns::new(receiver.capacity().get() + MAX_IN_FLIGHT)),
        available: Notify::new(),
        depth: context.gauge("inbox_depth", "MAC columns waiting for a voter report"),
        dropped: context.counter(
            "inbox_dropped",
            "Unanswered columns dropped at a full voter queue",
        ),
    });
    let pending = Pending::default();
    let transport = dispersal::Metrics::new(&context);
    let fallback = Arc::new(approval::Fallback::default());
    let (gate, writer) = if coded {
        let (gate, writer) = coded::open(
            &context,
            me,
            peers.clone(),
            sender.clone(),
            strategy.clone(),
            committee.clone(),
            fallback.clone(),
        );
        (Some(gate), Some(writer))
    } else {
        (None, None)
    };
    let collector = Arc::new(Proposer {
        me,
        peers: peers.clone(),
        sender: sender.clone(),
        committee,
        pending: pending.clone(),
        inbox: inbox.clone(),
        strategy: strategy.clone(),
        limit: Semaphore::new(MAX_IN_FLIGHT),
        transaction_budget,
        transport: transport.clone(),
        quorum_duration: context.histogram(
            "quorum_duration",
            "Seconds from column dispatch to 41 valid reports",
            Buckets::NETWORK,
        ),
        resends: context.counter(
            "column_retries",
            "Voter columns sent again while waiting for a quorum",
        ),
        timeouts: context.counter(
            "quorum_timeouts",
            "Batches that timed out waiting for a MAC report quorum",
        ),
    });
    let authorizer = Authorizer::new(move |rows| {
        let collector = collector.clone();
        let certified = !coded
            || rows
                .first()
                .is_none_or(|(tx, _)| fallback.requires_proof(tx.is_local_mac()));
        async move {
            if certified {
                return collector.authorize(rows).await;
            }
            // Admission has already authenticated the client and durably
            // committed the screen. Authorization waits for the exact block.
            Ok(rows
                .into_iter()
                .map(|(tx, fields)| tx.with_mac_fields(fields))
                .collect())
        }
    });
    let responder = Responder {
        voter,
        response_rejections: context.counter(
            "report_send_rejected",
            "MAC reports refused by the network sender",
        ),
        report_duration: context.histogram(
            "report_duration",
            "Seconds to evaluate and persist a group of voter reports",
            Buckets::CRYPTOGRAPHY,
        ),
        report_batches: context.counter(
            "report_batches",
            "Number of input batches handled by this voter",
        ),
        score_count: context.gauge("local_scores_size", "Distinct durable local MAC scores"),
        signer: Arc::new(signer),
        strategy,
        me,
        peers: peers.clone(),
        pending: pending.clone(),
        sender: sender.clone(),
    };
    // Peer dispatch must stay responsive while a voter is scoring or syncing.
    let reader = tokio::spawn(receive(
        receiver,
        peers,
        pending,
        inbox.clone(),
        me,
        sender,
        transport,
        writer.as_ref().map(|writer| writer.net.clone()),
    ));
    let writer = tokio::spawn(responder.run(inbox, writer));
    let task = Box::pin(async move {
        tokio::select! {
            result = reader => panic!("MAC peer channel closed: {result:?}"),
            result = writer => panic!("MAC responder stopped: {result:?}"),
        }
    });
    (admission, authorizer, gate, task)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Copying;
    use constantinople_auth::Report;

    #[test]
    fn pressure_on_one_proposer_preserves_peer_progress_and_fifo_order() {
        let mut queue = Columns::new(4);
        let peer = Participant::new;
        for i in 0..4 {
            assert!(queue.push(peer(0), IoBuf::from(vec![i])));
        }
        assert!(!queue.push(peer(0), IoBuf::from(vec![9])));
        for i in 1..VALIDATORS {
            assert!(queue.push(peer(i as u32), IoBuf::from(vec![0])));
        }
        assert_eq!(queue.len, 4 + VALIDATORS - 1);
        for i in 0..VALIDATORS {
            let (sender, mut bytes) = queue.pop().unwrap();
            assert_eq!(sender, peer(i as u32));
            assert_eq!(bytes.get_u8(), 0);
        }
        for i in 1..4 {
            let (sender, mut bytes) = queue.pop().unwrap();
            assert_eq!(sender, peer(0));
            assert_eq!(bytes.get_u8(), i);
        }
        assert!(queue.pop().is_none());
        assert_eq!(queue.len, 0);
        let mut queue = Columns::new(MAX_IN_FLIGHT * 2);
        for _ in 0..MAX_IN_FLIGHT {
            assert!(queue.push(peer(2), IoBuf::from(vec![1])));
        }
        assert!(!queue.push(peer(2), IoBuf::from(vec![1])));
        assert!(queue.push(peer(1), IoBuf::from(vec![1])));
        assert_eq!(queue.pop().unwrap().0, peer(2));
        assert_eq!(queue.pop().unwrap().0, peer(1));
    }

    #[test]
    fn collection_counts_an_authenticated_peer_once_and_releases_cancelled_subjects() {
        let pending = Pending::default();
        let id = [9; 32];
        let first = Participant::new(3);
        let other = Participant::new(4);
        let key = Secret::decode(Copying(&[7; 32])).unwrap();
        let vote = Vote::sign(&key, first, &id, Report::empty());
        let mut active = pending.register(id).unwrap();
        assert!(pending.register(id).is_none());
        pending.deliver(other, &id, vote.clone());
        pending.deliver(first, &[8; 32], vote.clone());
        assert!(active.votes.try_recv().is_err());
        pending.deliver(first, &id, vote.clone());
        pending.deliver(first, &id, vote.clone());
        assert_eq!(active.votes.try_recv().unwrap(), vote);
        assert!(active.votes.try_recv().is_err());
        drop(active);
        assert!(pending.0.lock().is_empty());
        let mut retry = pending.register(id).unwrap();
        pending.deliver(first, &id, vote.clone());
        assert_eq!(retry.votes.try_recv().unwrap(), vote);
    }
}
