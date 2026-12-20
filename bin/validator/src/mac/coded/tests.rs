use super::*;
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{Copying, DecodeExt};
use commonware_cryptography::Signer;
use commonware_p2p::{CheckedSender, LimitedSender, utils::mocks::inert_channel};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock as _, IoBufs, Runner as _, deterministic};
use constantinople_auth::{Report, approval::Secret, local::Network as Roster};
use constantinople_primitives::{
    AccountKey, Sealable as _, Transaction as Payment, TransactionPublicKey,
};
use std::{num::NonZeroU64, pin::pin};

const LEADER: Participant = Participant::new(7);

fn group(local: bool, seed: u8) -> Group {
    let sender = if local {
        TransactionPublicKey::local_mac([8; 32].into(), LEADER)
    } else {
        TransactionPublicKey::x25519([8; 32].into())
    };
    let width = if local {
        COLUMN_BITS
    } else {
        tag_bits(VALIDATORS as u32)
    };
    let rows = (0..2)
        .map(|i| {
            let mut packed = vec![0; Tags::encoded_size(width, VALIDATORS)];
            packed[0] = VALIDATORS as u8;
            // The first and second payments have different data in every column.
            if i == 1 {
                for byte in packed[1..].iter_mut().take(2) {
                    *byte = 0xff;
                }
            }
            if local {
                for (peer, field) in packed[1..].as_chunks_mut::<12>().0.iter_mut().enumerate() {
                    field[0] = peer as u8;
                    field[1] = i as u8;
                }
            }
            let tags = Tags::read_cfg(
                &mut Copying(&packed),
                &(width, RangeCfg::new(VALIDATORS..=VALIDATORS)),
            )
            .unwrap();
            let tx = Payment::mac(
                sender.clone(),
                AccountKey::from([5; 32]),
                NonZeroU64::MIN,
                i,
            );
            Transaction::new_mac(tx.seal(&mut Blake3::default())).with_mac_fields(tags)
        })
        .collect::<Vec<_>>();
    Group {
        id: [seed; 32],
        batch: [seed.wrapping_add(1); 32],
        local,
        proposer: LEADER,
        rows: Arc::new(rows),
    }
}

#[test]
fn coded_columns_keep_only_the_two_requested_fields_in_row_order() {
    deterministic::Runner::default().start(|ctx| async move {
        let router = Router::new(&ctx);
        for local in [false, true] {
            for v in 0..VALIDATORS {
                let group = group(local, (v + usize::from(local) * VALIDATORS) as u8);
                let wire = group.columns(&Sequential).unwrap().swap_remove(v);
                assert_eq!(wire.len(), 1 + 32 + Tags::encoded_size(group.width(), 2));
                let packet = wire.slice(1..);
                let send = |peer| router.receive(peer, COLUMN, IoBuf::from(packet.clone()));
                send(Participant::new(3)); // another proposer cannot contribute this column
                if v % 2 == 0 {
                    send(LEADER);
                }
                let mut waiter = router.register(&group).unwrap();
                if v % 2 != 0 {
                    assert!(waiter.packets.try_recv().is_err());
                }
                send(LEADER);
                send(LEADER);
                let msg = waiter.packets.recv().await.unwrap();
                assert_eq!(msg.peer, LEADER);
                let work = group.work(msg.data).unwrap();
                assert_eq!(work.batch, group.batch);
                for (i, tx) in group.rows.iter().enumerate() {
                    assert_eq!(work.request.fields.get(i), tx.mac_fields().unwrap().get(v));
                }
                assert!(waiter.packets.try_recv().is_err());
                assert!(router.register(&group).is_none());
            }
        }
    });
}

#[test]
fn coded_early_messages_are_bounded_and_isolated_by_authenticated_peer() {
    deterministic::Runner::default().start(|ctx| async move {
        let router = Router::new(&ctx);
        let target = group(true, 99);
        let wire = target.columns(&Sequential).unwrap().remove(0);
        router.receive(LEADER, COLUMN, IoBuf::from(wire.slice(1..)));
        for i in 0..EARLY_PACKETS + 1 {
            let mut msg = vec![i as u8; 32];
            msg.push(0);
            router.receive(Participant::new(3), REPORT, IoBuf::from(msg));
        }
        assert_eq!(router.state.lock().early[3].queue.len(), EARLY_PACKETS);
        let mut waiter = router.register(&target).unwrap();
        assert_eq!(waiter.packets.try_recv().unwrap().peer, LEADER);
        drop(waiter);
        router.receive(LEADER, COLUMN, IoBuf::from(wire.slice(1..)));
        let state = router.state.lock();
        assert!(state.active.is_empty());
        assert!(state.early[usize::from(LEADER)].queue.is_empty());
    });
}

fn committee() -> (Vec<Secret>, Set<Identity>, Arc<Committee>) {
    let keys = (0..VALIDATORS)
        .map(|i| Secret::decode(Copying(&[i as u8; 32])).unwrap())
        .collect::<Vec<_>>();
    let roster = (0..VALIDATORS)
        .map(|i| ([i as u8; 32], [i as u8; 32].into()))
        .collect::<Vec<_>>();
    let committee = Committee::new(
        Roster::new(&roster).unwrap(),
        keys.iter().map(Signer::public_key).collect(),
        true,
        true,
    )
    .unwrap();
    let peers = Set::from_iter_dedup(
        (0..VALIDATORS).map(|i| Identity::decode(Copying(&[i as u8; 32])).unwrap()),
    );
    (keys, peers, Arc::new(committee))
}

#[test]
fn coded_quorum_needs_41_matching_peers_and_every_row_must_pass() {
    deterministic::Runner::default().start(|ctx| async move {
        let (keys, peers, committee) = committee();
        let (sender, _rx) = inert_channel(peers.as_ref());
        let (service, mut writer) = service(
            &ctx,
            Participant::new(9),
            peers,
            sender,
            Sequential,
            committee,
            Arc::default(),
        );
        for local in [true, false] {
            for okay in [true, false] {
                let g = group(local, 2 * u8::from(local) + u8::from(okay));
                let id = g.id;
                let column = g.columns(&Sequential).unwrap().remove(9);
                let submit = |peer: usize, key: usize, bound: &Id| {
                    let vote = Vote::sign_coded(
                        &keys[key],
                        Participant::from_usize(key),
                        bound,
                        Report::new(&[true, okay]),
                    );
                    let wire = encode(REPORT, &id, &vote);
                    service.net.router.receive(
                        Participant::from_usize(peer),
                        REPORT,
                        IoBuf::from(wire.slice(1..)),
                    );
                };
                // Early votes, a duplicate, an authentic vote for another
                // proposal and a voter trying to consume a different slot.
                for i in 0..QUORUM - 1 {
                    submit(i, i, &id);
                }
                submit(0, 0, &id);
                submit(40, 40, &[99; 32]);
                submit(41, 42, &id);
                let mut decision = pin!(service.collect(g, false));
                assert!(futures::poll!(&mut decision).is_pending());
                assert!(writer.queue.try_recv().is_err());
                submit(42, 42, &id);
                assert!(futures::poll!(&mut decision).is_pending());
                service
                    .net
                    .receive(LEADER, COLUMN, IoBuf::from(column.slice(1..)));
                assert_eq!(decision.await, Some(okay));
                assert_eq!(writer.queue.try_recv().unwrap().id, id);
                assert!(!service.fallback.requires_proof(local));
            }
        }
    });
}

#[derive(Clone)]
struct Outbox(mpsc::UnboundedSender<(Vec<Identity>, IoBuf)>);

struct Dispatch(Outbox, Vec<Identity>);

impl LimitedSender for Outbox {
    type Name = Identity;
    type Checked<'a> = Dispatch;

    fn check(
        &mut self,
        recipients: Recipients<Identity>,
    ) -> Result<Dispatch, std::time::SystemTime> {
        Ok(Dispatch(
            self.clone(),
            match recipients {
                Recipients::One(peer) => vec![peer],
                Recipients::Some(peers) => peers,
                _ => panic!("all MAC messages have explicit recipients"),
            },
        ))
    }
}

impl CheckedSender for Dispatch {
    type Name = Identity;

    fn recipients(&self) -> Vec<Identity> {
        self.1.clone()
    }

    fn send(self, message: impl Into<IoBufs> + Send, _: bool) -> Unreliable<Feedback> {
        self.0.0.send((self.1, message.into().coalesce())).unwrap();
        Unreliable::new(Feedback::Ok)
    }
}

#[test]
fn nine_silent_voters_and_a_lost_column_and_report_use_only_targeted_repairs() {
    deterministic::Runner::default().start(|ctx| async move {
        let (keys, roster, committee) = committee();
        let (tx, mut out) = mpsc::unbounded_channel();
        let me = Participant::new(9);
        let voter = Participant::new(40);
        let make = |who| {
            service(
                &ctx,
                who,
                roster.clone(),
                Outbox(tx.clone()),
                Sequential,
                committee.clone(),
                Arc::default(),
            )
        };
        let (follower, mut writer) = make(me);
        let (leader, _leader_writer) = make(LEADER);
        let (last, _last_writer) = make(voter);
        for local in [false, true] {
            let g = group(local, 80 + u8::from(local));
            let id = g.id;
            let columns = g.columns(&Sequential).unwrap();
            let expected = columns[usize::from(me)].clone();
            leader.net.repairs.lock().columns(id, columns);
            for (i, key) in keys.iter().enumerate().take(QUORUM) {
                let peer = Participant::from_usize(i);
                let vote = Vote::sign_coded(key, peer, &id, Report::empty());
                let wire = encode(REPORT, &id, &vote);
                if peer == voter {
                    last.net.repairs.lock().report(id, wire);
                } else {
                    follower
                        .net
                        .receive(peer, REPORT, IoBuf::from(wire.slice(1..)));
                }
            }
            let mut decision = pin!(follower.collect(g, false));
            assert!(futures::poll!(&mut decision).is_pending());
            assert!(out.try_recv().is_err());
            // Simulate work prefetched more than the former eight-second timeout ago.
            ctx.sleep(9 * RETRY).await;
            assert!(futures::poll!(&mut decision).is_pending());
            let (targets, mut request) = out.try_recv().unwrap();
            assert_eq!(targets, vec![roster[usize::from(LEADER)].clone()]);
            assert_eq!(request.get_u8(), GET_COLUMN);
            assert_eq!(request.remaining(), 32);
            leader.net.receive(me, GET_COLUMN, request);
            let (targets, mut request) = out.try_recv().unwrap();
            assert_eq!(targets, roster.iter().skip(40).cloned().collect::<Vec<_>>());
            assert_eq!(request.get_u8(), GET_REPORT);
            assert_eq!(request.remaining(), 32);
            last.net.receive(me, GET_REPORT, request);
            let (targets, mut wire) = out.try_recv().unwrap();
            assert_eq!(targets, vec![roster[usize::from(me)].clone()]);
            assert_eq!(wire.as_ref(), expected.as_ref());
            assert_eq!(wire.get_u8(), COLUMN);
            follower.net.receive(LEADER, COLUMN, wire);
            assert!(futures::poll!(&mut decision).is_pending());
            assert_eq!(writer.queue.try_recv().unwrap().id, id);
            let (targets, mut wire) = out.try_recv().unwrap();
            assert_eq!(targets, vec![roster[usize::from(me)].clone()]);
            assert_eq!(wire.get_u8(), REPORT);
            follower.net.receive(voter, REPORT, wire);
            assert_eq!(decision.await, Some(true));
            assert!(writer.queue.try_recv().is_err());
            assert!(out.try_recv().is_err());
        }
    });
}

#[test]
fn only_our_own_verified_negative_group_changes_its_admission_path() {
    deterministic::Runner::default().start(|ctx| async move {
        let (keys, peers, committee) = committee();
        let (sender, _rx) = inert_channel(peers.as_ref());
        let (leader, _writer) = service(
            &ctx,
            LEADER,
            peers,
            sender,
            Sequential,
            committee,
            Arc::default(),
        );
        for (i, local, okay) in [(0, false, true), (1, false, false), (2, true, true)] {
            let g = group(local, i);
            for (index, key) in keys.iter().enumerate().take(QUORUM) {
                let peer = Participant::from_usize(index);
                let vote = Vote::sign_coded(key, peer, &g.id, Report::new(&[true, okay]));
                let wire = encode(REPORT, &g.id, &vote);
                leader
                    .net
                    .receive(peer, REPORT, IoBuf::from(wire.slice(1..)));
            }
            assert_eq!(leader.collect(g, true).await, Some(okay));
            assert_eq!(leader.fallback.requires_proof(false), i >= 1);
            assert!(!leader.fallback.requires_proof(true));
        }
    });
}
