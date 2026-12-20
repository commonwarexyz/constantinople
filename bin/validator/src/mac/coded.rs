//! Private columns join the one coded consensus body at each validator.
//! A peer packet can populate a bounded mailbox. Only a locally reconstructed
//! block or our own sealed proposal creates work for the durable voter.

use super::{GROUP_SIZE, Id, Identity, QUORUM, Request, Transaction, VALIDATORS};
use bytes::{Buf as _, Bytes, BytesMut};
use commonware_codec::{DecodeExt as _, EncodeSize, RangeCfg, Read, ReadExt as _, Write};
use commonware_cryptography_blake3::Blake3;
use commonware_p2p::{Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{
    IoBuf,
    telemetry::metrics::{Counter, Gauge, Histogram, MetricsExt as _, histogram::Buckets},
};
use commonware_storage::Context;
use commonware_utils::{
    Participant,
    ordered::{Quorum as _, Set},
    sync::Mutex,
};
use constantinople_auth::{
    MAX_ENTRIES, Tags,
    approval::{Certificate, Committee, Vote, coded_subject, subject},
    local::COLUMN_BITS,
    tag_bits,
};
use constantinople_engine::{
    MacGate,
    types::{EngineBlock, EngineCommitment},
};
use constantinople_primitives::{TRANSACTION_NAMESPACE, approval};
use futures::future::join_all;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, atomic::AtomicBool},
};
use tokio::{sync::mpsc, time::Instant};

pub(super) const COLUMN: u8 = 4;
pub(super) const REPORT: u8 = 5;

// Covers two modes across a 16-view term pipeline. Per-peer limits keep a
// sender from displacing another voter's data, even on equivocation.
const EARLY_PACKETS: usize = 72;
const EARLY_BYTES: usize = 16 << 20;

type Payload = EngineCommitment<Blake3, Identity>;
type Block = EngineBlock<Blake3, Identity>;

struct Packet {
    kind: u8,
    peer: Participant,
    data: IoBuf,
}

#[derive(Default)]
struct Early {
    queue: VecDeque<(Id, Packet)>,
    bytes: usize,
}

impl Early {
    fn push(&mut self, id: Id, packet: Packet) -> usize {
        if self
            .queue
            .iter()
            .any(|(key, p)| key == &id && p.kind == packet.kind)
        {
            return 0;
        }
        self.bytes += packet.data.remaining();
        self.queue.push_back((id, packet));
        let mut dropped = 0;
        while self.queue.len() > EARLY_PACKETS || self.bytes > EARLY_BYTES {
            let (_, old) = self.queue.pop_front().expect("over limit");
            self.bytes -= old.data.remaining();
            dropped += 1;
        }
        dropped
    }

    fn flush(&mut self, id: Id, inbox: &mut Slot) {
        while let Some(i) = self.queue.iter().position(|(key, _)| *key == id) {
            let (_, packet) = self.queue.remove(i).expect("matching index");
            self.bytes -= packet.data.remaining();
            inbox.deliver(packet);
        }
    }
}

struct Slot {
    proposer: Participant,
    count: usize,
    column_size: usize,
    column: bool,
    seen: u64,
    sender: mpsc::Sender<Packet>,
}

impl Slot {
    fn deliver(&mut self, packet: Packet) {
        match packet.kind {
            COLUMN
                if packet.peer == self.proposer
                    && !self.column
                    && packet.data.remaining() == self.column_size =>
            {
                self.column = true;
            }
            REPORT if packet.data.remaining() <= Vote::coded_limit(self.count) => {
                let bit = 1u64 << packet.peer.get();
                if self.seen & bit != 0 {
                    return;
                }
                self.seen |= bit;
            }
            _ => return,
        }
        // Channel capacity is one report per authenticated sender, plus one column.
        let _ = self.sender.try_send(packet);
    }
}

struct State {
    active: HashMap<Id, Slot>,
    early: [Early; VALIDATORS],
    // Suppress late responses after the quorum, separate from early inputs.
    complete: VecDeque<Id>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            active: HashMap::new(),
            early: std::array::from_fn(|_| Early::default()),
            complete: VecDeque::new(),
        }
    }
}

#[derive(Clone)]
pub(super) struct Router {
    state: Arc<Mutex<State>>,
    drops: Counter,
    active: Gauge,
    width: Histogram,
}

impl Router {
    fn new(context: &impl Context) -> Self {
        Self {
            state: Arc::default(),
            drops: context.counter(
                "coded_early_evictions",
                "Unmatched early MAC packets evicted at their sender limit",
            ),
            active: context.gauge("coded_outstanding", "Coded MAC report groups in progress"),
            width: context.histogram(
                "coded_concurrency",
                "Concurrent report groups when starting a new group",
                [1., 2., 3., 4., 6., 8., 12., 16., 24., 32., 64.],
            ),
        }
    }

    pub(super) fn receive(&self, peer: Participant, kind: u8, mut wire: IoBuf) {
        let Ok(id) = Id::read(&mut wire) else { return };
        let cap = match kind {
            COLUMN => Tags::encoded_size(COLUMN_BITS, MAX_ENTRIES),
            REPORT => Vote::coded_limit(MAX_ENTRIES),
            _ => return,
        };
        if !wire.has_remaining() || wire.remaining() > cap || usize::from(peer) >= VALIDATORS {
            return;
        }
        let mut state = self.state.lock();
        let packet = Packet {
            kind,
            peer,
            data: wire,
        };
        if let Some(slot) = state.active.get_mut(&id) {
            slot.deliver(packet);
        } else if !state.complete.contains(&id) {
            let dropped = state.early[usize::from(peer)].push(id, packet);
            if dropped != 0 {
                self.drops.inc_by(dropped as u64);
            }
        }
    }

    fn register(&self, group: &Group) -> Option<Collection> {
        let id = group.id;
        let mut state = self.state.lock();
        if state.active.contains_key(&id) || state.active.len() >= EARLY_PACKETS {
            return None;
        }
        let (sender, packets) = mpsc::channel(VALIDATORS + 1);
        let count = group.rows.len();
        let mut slot = Slot {
            proposer: group.proposer,
            count,
            column_size: Tags::encoded_size(group.width(), count),
            column: false,
            seen: 0,
            sender,
        };
        for peer in &mut state.early {
            peer.flush(id, &mut slot);
        }
        state.active.insert(id, slot);
        self.active.set(state.active.len() as i64);
        self.width.observe(state.active.len() as f64);
        Some(Collection {
            router: self.clone(),
            id,
            packets,
        })
    }
}

struct Collection {
    router: Router,
    id: Id,
    packets: mpsc::Receiver<Packet>,
}

impl Drop for Collection {
    fn drop(&mut self) {
        let mut state = self.router.state.lock();
        state.active.remove(&self.id);
        self.router.active.set(state.active.len() as i64);
        if state.complete.len() >= EARLY_PACKETS {
            state.complete.pop_front();
        }
        state.complete.push_back(self.id);
    }
}

pub(super) struct Work {
    pub id: Id,
    pub batch: Id,
    pub request: Request,
}

struct Group {
    id: Id,
    batch: Id,
    proposer: Participant,
    local: bool,
    rows: Arc<Vec<Transaction>>,
}

impl Group {
    fn width(&self) -> u32 {
        if self.local {
            COLUMN_BITS
        } else {
            tag_bits(VALIDATORS as u32)
        }
    }

    fn columns(&self, strategy: &impl Strategy) -> Option<Vec<Bytes>> {
        let width = self.width();
        let fields: Vec<_> = self
            .rows
            .iter()
            .map(|tx| {
                tx.mac_fields()
                    .filter(|t| t.len() == VALIDATORS && t.bits() == width)
            })
            .collect::<Option<_>>()?;
        Some(
            strategy.map_collect_vec_with_multiplier(0..VALIDATORS, fields.len(), |i| {
                let mut tags = Tags::with_capacity(width, fields.len());
                for row in &fields {
                    tags.push(&row.get(i).expect("checked column width"));
                }
                encode(COLUMN, &self.id, &tags)
            }),
        )
    }

    fn work(&self, mut data: IoBuf) -> Option<Work> {
        let n = self.rows.len();
        let fields = Tags::read_cfg(&mut data, &(self.width(), RangeCfg::new(n..=n))).ok()?;
        if data.has_remaining() {
            return None;
        }
        Some(Work {
            id: self.id,
            batch: self.batch,
            request: Request {
                proposer: self.proposer,
                transactions: self.rows.clone(),
                fields,
            },
        })
    }
}

fn encode(kind: u8, id: &Id, body: &(impl Write + EncodeSize)) -> Bytes {
    let mut bytes = BytesMut::with_capacity(1 + id.len() + body.encode_size());
    kind.write(&mut bytes);
    id.write(&mut bytes);
    body.write(&mut bytes);
    bytes.freeze()
}

fn groups(
    block: &Block,
    payload: &Payload,
    committee: &Committee,
    proposer: Participant,
    strategy: &impl Strategy,
) -> Option<Vec<Group>> {
    let body = block.body.as_slice();
    if body.iter().any(|row| row.has_approval()) {
        // The recovery path carries its entire detached certificate. Even a
        // single proof demands full detached verification of every MAC row.
        return approval::verify(TRANSACTION_NAMESPACE, body, committee, proposer, strategy)
            .then(Vec::new);
    }
    if !approval::verify_coded(TRANSACTION_NAMESPACE, body, committee, proposer, strategy) {
        return None;
    }
    let mut by_mode = [Vec::new(), Vec::new()];
    for row in body {
        let tx = row.get()?;
        if tx.is_mac() {
            by_mode[usize::from(tx.is_local_mac())].push(tx.clone());
        }
    }
    let mut groups = Vec::new();
    for (index, rows) in by_mode.into_iter().enumerate() {
        if rows.is_empty() {
            continue;
        }
        let local = index == 1;
        let digests: Vec<_> = rows.iter().map(|tx| tx.message_digest().0).collect();
        let batch = subject(committee.network(), proposer, local, &digests);
        groups.push(Group {
            id: coded_subject(payload.as_ref(), &batch),
            batch,
            proposer,
            local,
            rows: Arc::new(rows),
        });
    }
    Some(groups)
}

#[derive(Clone)]
pub(super) struct Network<S> {
    sender: S,
    me: Participant,
    peers: Set<Identity>,
    pub router: Router,
    column_bytes: Counter,
    report_bytes: Counter,
    rejected: Counter,
}

impl<S: Sender<Name = Identity>> Network<S> {
    fn dispatch(&self, target: Recipients<Identity>, bytes: Bytes, reports: bool) {
        let size = bytes.len() as u64;
        let mut sender = self.sender.clone();
        let expected = if reports { VALIDATORS - 1 } else { 1 };
        let n = sender.send(target, bytes, reports).len();
        if n < expected {
            self.rejected.inc_by((expected - n) as u64);
        }
        let metric = if reports {
            &self.report_bytes
        } else {
            &self.column_bytes
        };
        metric.inc_by(size * n as u64);
    }

    fn deliver_self(&self, kind: u8, bytes: Bytes) {
        self.router
            .receive(self.me, kind, IoBuf::from(bytes.slice(1..)));
    }

    pub fn multicast(&self, id: Id, vote: Vote) {
        let bytes = encode(REPORT, &id, &vote);
        self.deliver_self(REPORT, bytes.clone());
        let peers = self
            .peers
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != usize::from(self.me))
            .map(|(_, p)| p.clone())
            .collect();
        self.dispatch(Recipients::Some(peers), bytes, true);
    }
}

struct Service<S, St> {
    net: Network<S>,
    jobs: mpsc::Sender<Work>,
    committee: Arc<Committee>,
    strategy: St,
    elapsed: Histogram,
    positive: Counter,
    negative: Counter,
    invalid: Counter,
}

impl<S: Sender<Name = Identity>, St: Strategy> Service<S, St> {
    async fn collect(&self, group: Group, own: bool) -> Option<bool> {
        let started = Instant::now();
        let count = group.rows.len();
        let mut wait = self.net.router.register(&group)?;
        let group = Arc::new(group);
        if own {
            let column_group = group.clone();
            let columns = self
                .strategy
                .spawn(count * VALIDATORS, move |st| column_group.columns(&st))
                .await?;
            for (i, wire) in columns.into_iter().enumerate() {
                if i == usize::from(self.net.me) {
                    self.net.deliver_self(COLUMN, wire);
                } else {
                    self.net
                        .dispatch(Recipients::One(self.net.peers[i].clone()), wire, false);
                }
            }
        }

        let mut votes = Vec::with_capacity(QUORUM);
        while votes.len() < QUORUM {
            let mut incoming = Vec::with_capacity(QUORUM - votes.len());
            while incoming.len() + votes.len() < QUORUM {
                let packet = wait.packets.recv().await?;
                if packet.kind == COLUMN {
                    if let Some(work) = group.work(packet.data) {
                        // Ownership passes to the single journal writer. Losing
                        // this view will not cancel a started commit.
                        self.jobs.send(work).await.ok()?;
                    }
                } else {
                    incoming.push(packet);
                }
            }
            let committee = self.committee.clone();
            let id = group.id;
            let checked = self
                .strategy
                .spawn(incoming.len(), move |st| {
                    st.map_collect_vec(incoming, |packet| {
                        let vote = Vote::decode(packet.data).ok()?;
                        (vote.signer == packet.peer && vote.verify_coded(&committee, &id))
                            .then_some(vote)
                    })
                })
                .await;
            self.invalid
                .inc_by(checked.iter().filter(|v| v.is_none()).count() as u64);
            votes.extend(checked.into_iter().flatten());
        }
        votes.sort_unstable_by_key(|v| v.signer);
        let approved = Certificate::new(votes)?.all_approved(group.local, count);
        self.elapsed.observe(started.elapsed().as_secs_f64());
        if approved {
            self.positive.inc();
        } else {
            self.negative.inc();
        }
        Some(approved)
    }

    async fn check(&self, payload: Payload, block: Block, own: bool) -> Option<bool> {
        let proposer = self.net.peers.index(&block.header.context.leader)?;
        if own && proposer != self.net.me {
            return Some(false);
        }
        if block.body.is_empty() {
            return Some(true);
        }
        let committee = self.committee.clone();
        let groups = self
            .strategy
            .spawn(block.body.len(), move |st| {
                groups(&block, &payload, &committee, proposer, &st)
            })
            .await;
        let Some(groups) = groups else {
            return Some(false);
        };
        let decisions = join_all(groups.into_iter().map(|g| self.collect(g, own))).await;
        if decisions.contains(&Some(false)) {
            return Some(false);
        }
        decisions
            .into_iter()
            .all(|v| v == Some(true))
            .then_some(true)
    }
}

pub(super) struct Writer<S> {
    pub net: Network<S>,
    queue: mpsc::Receiver<Work>,
}

impl<S> Writer<S> {
    pub async fn next(writer: &mut Option<Self>) -> Vec<Work> {
        let Some(writer) = writer else {
            return std::future::pending().await;
        };
        let mut jobs = Vec::with_capacity(GROUP_SIZE);
        if writer.queue.recv_many(&mut jobs, GROUP_SIZE).await == 0 {
            return std::future::pending().await;
        }
        jobs
    }
}

pub(super) fn open<S: Sender<Name = Identity>, St: Strategy>(
    context: &impl Context,
    me: Participant,
    peers: Set<Identity>,
    sender: S,
    strategy: St,
    committee: Arc<Committee>,
    fallback: Arc<AtomicBool>,
) -> (MacGate<Blake3, Identity>, Writer<S>) {
    let (service, writer) = service(context, me, peers, sender, strategy, committee);
    let gate = MacGate::new(fallback, move |payload, block, own| {
        let service = service.clone();
        async move { service.check(payload, block, own).await }
    });
    (gate, writer)
}

fn service<S: Sender<Name = Identity>, St: Strategy>(
    context: &impl Context,
    me: Participant,
    peers: Set<Identity>,
    sender: S,
    strategy: St,
    committee: Arc<Committee>,
) -> (Arc<Service<S, St>>, Writer<S>) {
    let (jobs, queue) = mpsc::channel(EARLY_PACKETS);
    let net = Network {
        sender,
        me,
        peers,
        router: Router::new(context),
        column_bytes: context.counter(
            "coded_column_bytes",
            "Private column payload bytes sent to voters",
        ),
        report_bytes: context.counter(
            "coded_report_bytes",
            "Block report payload bytes multicast to voting peers",
        ),
        rejected: context.counter(
            "coded_send_rejected",
            "Coded MAC messages refused by the transport",
        ),
    };
    let service = Arc::new(Service {
        net: net.clone(),
        jobs,
        committee,
        strategy,
        elapsed: context.histogram(
            "coded_quorum_duration",
            "Seconds from full proposal to 41 verified reports",
            Buckets::CRYPTOGRAPHY,
        ),
        positive: context.counter("coded_approved", "Groups with 41 verified positive reports"),
        negative: context.counter(
            "coded_rejected",
            "Groups with at least one negative outcome",
        ),
        invalid: context.counter("coded_invalid", "Invalid signatures or peer ordinals"),
    });
    (service, Writer { net, queue })
}

#[cfg(test)]
mod tests;
