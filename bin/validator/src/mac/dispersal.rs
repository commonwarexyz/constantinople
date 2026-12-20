//! Spread a batch over one extra hop, keeping every private column direct.
//!
//! For each group of seven voters, one receives the common payment bytes
//! from the proposer and forwards them to the other six. The proposer sends
//! every voter the hash of those bytes with its private column. A forwarder
//! cannot name another batch for a voter or cause a report on its own.
//! On timeout the proposer sends the original, self-contained request.

use super::{Id, Identity, MAX_BATCH, MAX_IN_FLIGHT, RETRY, Transaction, VALIDATORS};
use bytes::Buf as _;
use commonware_codec::{RangeCfg, Read, ReadExt};
use commonware_cryptography::Hasher as _;
use commonware_cryptography_blake3::Blake3;
use commonware_p2p::{Recipients, Sender};
use commonware_runtime::{
    IoBuf, IoBufs,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use commonware_storage::Context;
use commonware_utils::{Participant, ordered::Set};
use std::collections::{HashMap, VecDeque};
use tokio::time::Instant;

pub(super) const BODY: u8 = 2;
pub(super) const FIELD: u8 = 3;
const GROUP: usize = 7;
const _: () = assert!(GROUP * GROUP + 1 == VALIDATORS);
// Charge the authenticated sender, even when it forwards another proposer's
// body. Filling either allowance cannot evict a different peer's messages.
const PEER_SLOTS: usize = MAX_IN_FLIGHT * 2;
const PEER_BYTES: usize = 4 * 1024 * 1024;

fn digest(body: &[u8]) -> Id {
    Blake3::hash(&[b"constantinople/mac/transport/v1", body]).0
}

// Remove the proposer from the fixed ordinal space before forming the groups.
fn rank(proposer: usize, voter: usize) -> usize {
    voter - usize::from(voter > proposer)
}

fn member(proposer: usize, rank: usize) -> usize {
    rank + usize::from(rank >= proposer)
}

fn relay(proposer: usize, group: usize, id: &Id) -> usize {
    member(proposer, group * GROUP + usize::from(id[0]) % GROUP)
}

#[derive(Clone)]
pub(super) struct Metrics {
    rejected: Counter,
    proposed: Counter,
    forwarded: Counter,
    evicted: Counter,
    expired: Counter,
    slots_full: Counter,
    bytes_full: Counter,
}

impl Metrics {
    pub(super) fn new(ctx: &impl Context) -> Self {
        Self {
            rejected: ctx.counter(
                "column_send_rejected",
                "MAC batch or column sends refused by the network",
            ),
            proposed: ctx.counter(
                "proposer_bytes",
                "MAC request payload bytes dispatched by the proposer",
            ),
            forwarded: ctx.counter(
                "forwarded_bytes",
                "Common MAC payload bytes dispatched by intermediaries",
            ),
            evicted: ctx.counter(
                "unpaired_drops",
                "Unpaired MAC request parts discarded before matching",
            ),
            expired: ctx.counter(
                "unpaired_expired",
                "Stored MAC request parts still unmatched at expiry",
            ),
            slots_full: ctx.counter(
                "unpaired_slots_full",
                "New MAC request parts refused at the per-peer entry limit",
            ),
            bytes_full: ctx.counter(
                "unpaired_bytes_full",
                "New MAC request parts refused at the per-peer byte limit with entries available",
            ),
        }
    }

    pub(super) fn send(
        &self,
        sender: &mut impl Sender<Name = Identity>,
        recipients: Recipients<Identity>,
        bytes: IoBufs,
        forwarding: bool,
    ) {
        let expected = match &recipients {
            Recipients::One(_) => 1,
            Recipients::Some(names) => names.len(),
            _ => unreachable!("MAC dispatch names each recipient"),
        };
        let size = bytes.remaining();
        let sent = sender.send(recipients, bytes, false).len();
        if sent < expected {
            self.rejected.inc_by((expected - sent) as u64);
        }
        let counter = if forwarding {
            &self.forwarded
        } else {
            &self.proposed
        };
        counter.inc_by((sent * size) as u64);
    }
}

fn message(proposer: usize, body: IoBuf) -> IoBufs {
    [IoBuf::from(vec![BODY, proposer as u8]), body].into()
}

/// Send the public portion once per group. The returned prefix is shared by
/// all 49 private messages and is never part of the signed report subject.
pub(super) fn distribute(
    proposer: Participant,
    body: IoBuf,
    peers: &Set<Identity>,
    sender: &mut impl Sender<Name = Identity>,
    metrics: &Metrics,
) -> IoBuf {
    let p = usize::from(proposer);
    let id = digest(body.as_ref());
    let relays = (0..GROUP)
        .map(|g| peers[relay(p, g, &id)].clone())
        .collect();
    metrics.send(sender, Recipients::Some(relays), message(p, body), false);
    let mut field = Vec::with_capacity(1 + id.len());
    field.push(FIELD);
    field.extend_from_slice(&id);
    field.into()
}

type Key = (Participant, Id);

#[derive(Default)]
struct Usage {
    slots: usize,
    bytes: usize,
}

struct Half {
    peer: Participant,
    body: bool,
    data: IoBuf,
}

/// Both arrival orders are normal. Keep completed keys as small tombstones
/// so duplicates cannot trigger a second fanout. Overflow only loses the fast
/// path. A direct retry neither waits for this cache nor depends on its state.
#[derive(Default)]
pub(super) struct Parts {
    entries: HashMap<Key, Option<Half>>,
    order: VecDeque<(Instant, Key, Participant)>,
    usage: HashMap<Participant, Usage>,
}

impl Parts {
    fn evict(&mut self, metrics: &Metrics) {
        let (_, key, peer) = self.order.pop_front().expect("entry queued for eviction");
        let usage = self.usage.get_mut(&peer).expect("charged peer");
        usage.slots -= 1;
        if let Some(Some(half)) = self.entries.remove(&key) {
            usage.bytes -= half.data.len();
            metrics.evicted.inc();
            metrics.expired.inc();
        }
    }

    fn pair(&mut self, key: Key, half: Half, metrics: &Metrics) -> Option<(IoBuf, IoBuf)> {
        let now = Instant::now();
        while self
            .order
            .front()
            .is_some_and(|(at, _, _)| now.duration_since(*at) >= RETRY)
        {
            self.evict(metrics);
        }
        if let Some(entry) = self.entries.get_mut(&key) {
            if entry.as_ref()?.body == half.body {
                return None;
            }
            let prior = entry.take()?;
            self.usage.get_mut(&prior.peer).expect("charged peer").bytes -= prior.data.len();
            return Some(if half.body {
                (half.data, prior.data)
            } else {
                (prior.data, half.data)
            });
        }
        let usage = self.usage.entry(half.peer).or_default();
        // Count exactly one reason, even if both limits are reached.
        if usage.slots >= PEER_SLOTS {
            metrics.slots_full.inc();
            metrics.evicted.inc();
            return None;
        }
        if usage.bytes + half.data.len() > PEER_BYTES {
            metrics.bytes_full.inc();
            metrics.evicted.inc();
            return None;
        }
        usage.slots += 1;
        usage.bytes += half.data.len();
        self.order.push_back((now, key, half.peer));
        self.entries.insert(key, Some(half));
        None
    }

    /// Only a FIELD received directly from the claimed proposer can complete
    /// a request. Hash the actual forwarded bytes before any journal work.
    pub(super) fn receive(
        &mut self,
        me: Participant,
        peer: Participant,
        kind: u8,
        mut bytes: IoBuf,
        metrics: &Metrics,
    ) -> Option<Joined> {
        let voter = usize::from(me);
        let (proposer, id) = match kind {
            BODY => {
                let p = usize::from(u8::read(&mut bytes).ok()?);
                if p >= VALIDATORS
                    || p == voter
                    || bytes.remaining() > MAX_BATCH * Transaction::MIN_SIZE + 5
                {
                    return None;
                }
                let mut cursor = bytes.clone();
                let count = usize::read_cfg(&mut cursor, &RangeCfg::new(1..=MAX_BATCH)).ok()?;
                if cursor.remaining() != count * Transaction::MIN_SIZE {
                    return None;
                }
                let id = digest(bytes.as_ref());
                let hub = relay(p, rank(p, voter) / GROUP, &id);
                if usize::from(peer) != if hub == voter { p } else { hub } {
                    return None;
                }
                (Participant::from_usize(p), id)
            }
            FIELD => {
                let id = Id::read(&mut bytes).ok()?;
                if peer == me || bytes.remaining() > MAX_BATCH * 12 + 5 || !bytes.has_remaining() {
                    return None;
                }
                (peer, id)
            }
            _ => return None,
        };
        let (body, field) = self.pair(
            (proposer, id),
            Half {
                peer,
                body: kind == BODY,
                data: bytes,
            },
            metrics,
        )?;
        let p = usize::from(proposer);
        let group = rank(p, voter) / GROUP;
        Some(Joined {
            proposer,
            body,
            field,
            forward: (relay(p, group, &id) == voter).then_some(group),
        })
    }
}

pub(super) struct Joined {
    pub(super) proposer: Participant,
    body: IoBuf,
    field: IoBuf,
    forward: Option<usize>,
}

impl Joined {
    pub(super) fn deliver(
        self,
        me: Participant,
        peers: &Set<Identity>,
        sender: &mut impl Sender<Name = Identity>,
        metrics: &Metrics,
    ) -> IoBuf {
        if let Some(g) = self.forward {
            let p = usize::from(self.proposer);
            let recipients = (g * GROUP..(g + 1) * GROUP)
                .map(|i| member(p, i))
                .filter(|&i| i != usize::from(me))
                .map(|i| peers[i].clone())
                .collect();
            metrics.send(
                sender,
                Recipients::Some(recipients),
                message(p, self.body.clone()),
                true,
            );
        }
        // Same wire format as a full direct request after its discriminator.
        IoBufs::from([self.body, self.field]).coalesce()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt as _};
    use commonware_p2p::utils::mocks::inert_channel;
    use commonware_runtime::{Runner as _, deterministic};

    fn part(i: usize) -> Participant {
        Participant::from_usize(i)
    }

    fn parts(p: usize, byte: u8) -> (IoBuf, IoBuf, Id) {
        let mut data = vec![byte; 1 + Transaction::MIN_SIZE];
        data[0] = 1;
        let id = digest(&data);
        let mut common = message(p, IoBuf::from(data)).coalesce();
        assert_eq!(common.get_u8(), BODY);
        let mut col = id.to_vec();
        col.extend_from_slice(&[1, 7, 8, 9]);
        (common, col.into(), id)
    }

    #[test]
    fn every_ordinal_receives_exactly_its_own_direct_column_in_either_order() {
        deterministic::Runner::default().start(|ctx| async move {
            let peers = Set::from_iter_dedup(
                (0..VALIDATORS).map(|i| Identity::decode(Copying(&[i as u8; 32])).unwrap()),
            );
            let (mut tx, _) = inert_channel(peers.as_ref());
            let metrics = Metrics::new(&ctx);
            for p in 0..VALIDATORS {
                let (body, _, id) = parts(p, p as u8);
                let common = body.slice(1..);
                let mut prefix = distribute(part(p), common.clone(), &peers, &mut tx, &metrics);
                assert_eq!(prefix.get_u8(), FIELD);
                assert_eq!(prefix.as_ref(), id);
                let mut hubs = [0; GROUP];
                for v in (0..VALIDATORS).filter(|&i| i != p) {
                    let group = rank(p, v) / GROUP;
                    let hub = relay(p, group, &id);
                    let from = if v == hub { p } else { hub };
                    let private = IoBuf::from(vec![1, v as u8, 2, 3]);
                    let field = IoBufs::from([prefix.clone(), private.clone()]).coalesce();
                    for reverse in [true, false] {
                        let mut cache = Parts::default();
                        let a = (from, BODY, body.clone());
                        let b = (p, FIELD, field.clone());
                        let (first, last) = if reverse { (b, a) } else { (a, b) };
                        let mut receive =
                            |(i, k, buf)| cache.receive(part(v), part(i), k, buf, &metrics);
                        assert!(receive(first.clone()).is_none());
                        assert!(receive(first.clone()).is_none());
                        let joined = receive(last.clone()).unwrap();
                        assert_eq!(joined.proposer, part(p));
                        assert_eq!(joined.forward, (v == hub).then_some(group));
                        if v == hub && !reverse {
                            hubs[group] += 1
                        }
                        let wire = joined.deliver(part(v), &peers, &mut tx, &metrics);
                        assert_eq!(wire.as_ref(), [common.as_ref(), private.as_ref()].concat());
                        assert!(receive(first).is_none());
                        assert!(receive(last).is_none());
                        assert!(cache.usage.values().all(|v| v.bytes == 0));
                    }
                }
                assert_eq!(hubs, [1; GROUP]);
            }
        })
    }

    #[test]
    fn a_relay_cannot_authorize_a_request_or_substitute_the_common_bytes() {
        deterministic::Runner::default().start(|ctx| async move {
            let metrics = Metrics::new(&ctx);
            let (body, field, id) = parts(0, 24);
            let hub = part(relay(0, 0, &id));
            let me = part(if hub == part(1) { 2 } else { 1 });
            let p = part(0);
            let mut cache = Parts::default();
            // A body from outside the assigned route is discarded.
            assert!(
                cache
                    .receive(me, part(49), BODY, body.clone(), &metrics)
                    .is_none()
            );
            assert!(cache.entries.is_empty());
            // A forged field from the intermediary only speaks for itself.
            assert!(
                cache
                    .receive(me, hub, FIELD, field.clone(), &metrics)
                    .is_none()
            );
            assert!(cache.receive(me, p, FIELD, field, &metrics).is_none());
            let mut other = body.as_ref().to_vec();
            other[2] ^= 1;
            assert!(
                cache
                    .receive(me, hub, BODY, other.into(), &metrics)
                    .is_none()
            );
            assert!(
                cache
                    .receive(me, hub, BODY, body.slice(..body.len() - 1), &metrics)
                    .is_none()
            );
            let joined = cache.receive(me, hub, BODY, body, &metrics).unwrap();
            assert_eq!(joined.proposer, p);
            assert!(joined.forward.is_none());
        })
    }

    #[test]
    fn incomplete_packets_are_bounded_and_expire_without_evicting_the_direct_path() {
        deterministic::Runner::default().start(|ctx| async move {
            let metrics = Metrics::new(&ctx);
            let mut parts = Parts::default();
            let key = |i: usize| (part(0), digest(&i.to_be_bytes()));
            let half = |peer, body, n| Half {
                peer: part(peer),
                body,
                data: IoBuf::from(vec![0; n]),
            };
            assert!(parts.pair(key(0), half(2, false, 32), &metrics).is_none());
            for i in 1..=PEER_SLOTS + 1 {
                assert!(parts.pair(key(i), half(1, true, 32), &metrics).is_none());
            }
            assert_eq!(parts.entries.len(), PEER_SLOTS + 1);
            assert_eq!(parts.usage[&part(1)].bytes, PEER_SLOTS * 32);
            assert_eq!(metrics.slots_full.get(), 1);
            assert_eq!(metrics.bytes_full.get(), 0);
            let big = PEER_BYTES / 4;
            for i in 1..=5 {
                assert!(
                    parts
                        .pair(key(PEER_SLOTS + i), half(3, true, big), &metrics)
                        .is_none()
                );
            }
            assert_eq!(parts.usage[&part(3)].bytes, PEER_BYTES);
            assert_eq!(metrics.bytes_full.get(), 1);
            assert_eq!(metrics.expired.get(), 0);
            assert_eq!(metrics.evicted.get(), 2);
            assert!(parts.pair(key(0), half(4, true, 64), &metrics).is_some());
            assert_eq!(parts.usage[&part(2)].bytes, 0);
            for (t, _, _) in &mut parts.order {
                *t -= RETRY;
            }
            assert!(parts.pair(key(0), half(1, true, 32), &metrics).is_none());
            assert_eq!(parts.usage[&part(1)].bytes, 32);
            assert_eq!(parts.usage[&part(3)].bytes, 0);
            assert_eq!(parts.entries.len(), 1);
            // The paired key's tombstone expired too, without losing a part.
            assert_eq!(metrics.expired.get(), (PEER_SLOTS + 4) as u64);
            assert_eq!(metrics.evicted.get(), (PEER_SLOTS + 6) as u64);
        })
    }
}
