use commonware_cryptography::PublicKey;
use commonware_p2p::{
    Message, Receiver, Sender,
    utils::mux::{self, MuxHandle, SubReceiver},
};
use commonware_utils::ordered::Set;
use std::{collections::VecDeque, num::NonZeroUsize};

/// Votes and certificates can arrive before we have persisted the previous
/// boundary. Keep each channel's messages in order, including the leader's
/// first notarize vote, which carries the proposal.
///
/// ```text
/// waiting for boundary    early messages -> FIFO + backfill hint
/// syncing proof           later messages -> mux queue
/// starting Simplex        FIFO -> mux queue -> ordinary verification
/// ```
#[derive(Debug)]
pub(crate) struct Inbox<P: PublicKey> {
    early: VecDeque<Message<P>>,
    live: SubReceiver<P>,
}

impl<P: PublicKey> Inbox<P> {
    pub(super) async fn register<S: Sender<Name = P>>(
        routes: &mut MuxHandle<S>,
        id: u64,
    ) -> super::BufferedChannel<S, P> {
        let (sender, live) = routes.register(id).await.expect("register epoch channel");
        (
            sender,
            Self {
                early: VecDeque::new(),
                live,
            },
        )
    }

    /// Divide one receive burst among the voters. Every arrival still
    /// identifies a possible source for the missing boundary.
    pub(super) async fn buffer(
        &mut self,
        participants: &Set<P>,
        counts: &mut [usize],
        max_size: usize,
    ) -> Message<P> {
        let message = self.live.recv().await.expect("epoch mux stopped");
        if message.1.len() <= max_size
            && let Some(index) = participants.position(&message.0)
            && counts[index] < self.live.capacity().get().div_ceil(participants.len())
        {
            counts[index] += 1;
            self.early.push_back(message.clone());
        }
        message
    }
}

impl<P: PublicKey> Receiver for Inbox<P> {
    type Name = P;
    type Error = mux::Error;

    async fn recv(&mut self) -> Result<Message<P>, Self::Error> {
        if let Some(message) = self.early.pop_front() {
            return Ok(message);
        }
        self.live.recv().await
    }

    fn capacity(&self) -> NonZeroUsize {
        self.live.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Signer as _;
    use commonware_macros::test_traced;
    use commonware_p2p::{
        Manager as _, Recipients,
        simulated::{self, Link},
        utils::mux::{Builder, GlobalSender, Muxer},
    };
    use commonware_runtime::{Quota, Runner, Supervisor, deterministic};
    use commonware_utils::{NZU32, NZUsize, ordered::Set, probability};
    use constantinople_primitives::epoch::PrivateKey;
    use std::{num::NonZeroU32, time::Duration};

    #[test_traced]
    fn early_votes_survive_the_epoch_handoff() {
        deterministic::Runner::default().start(|context| async move {
            // Use one physical channel across epochs.
            let (network, oracle) = simulated::Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();
            let [local, leader, noisy] = [0, 1, 2].map(|i| PrivateKey::from_seed(i).public_key());
            let voters = Set::from_iter_dedup([local.clone(), leader.clone(), noisy.clone()]);
            oracle.manager().track(0, voters.clone());
            let link = Link {
                latency: Duration::from_millis(1),
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            for peer in [&leader, &noisy] {
                oracle
                    .add_link(peer.clone(), local.clone(), link.clone())
                    .await
                    .unwrap();
            }
            let quota = Quota::per_second(NonZeroU32::MAX).allow_burst(NZU32!(4));
            let pair = oracle
                .control(local.clone())
                .register(0, quota)
                .await
                .unwrap();
            let (tx, _) = oracle
                .control(leader.clone())
                .register(0, quota)
                .await
                .unwrap();
            let (noisy_tx, _) = oracle
                .control(noisy.clone())
                .register(0, quota)
                .await
                .unwrap();
            let mut other = GlobalSender::new(noisy_tx);
            let mut sender = GlobalSender::new(tx);
            let mut send = |epoch, value| {
                let _ = sender.send(epoch, Recipients::One(local.clone()), vec![value], true);
            };

            // Open the next vote route while the current one is still active.
            let (mux, mut routes, mut backup) =
                Muxer::builder(context.child("votes"), pair.0, pair.1)
                    .with_backup()
                    .build();
            mux.start();
            let _current = Inbox::register(&mut routes, 0).await;
            let (_, mut epoch) = Inbox::register(&mut routes, 1).await;
            let mut counts = vec![0; voters.len()];

            // Oversized and excess messages still supply hints. Neither can
            // displace the leader's first vote.
            for body in [vec![0, 0], vec![1], vec![2], vec![3], vec![4], vec![5]] {
                let _ = other.send(1, Recipients::One(local.clone()), body, true);
                assert_eq!(epoch.buffer(&voters, &mut counts, 1).await.0, noisy);
            }
            send(1, 10);
            assert_eq!(epoch.buffer(&voters, &mut counts, 1).await.0, leader);

            // A separate route can still admit a larger message from the
            // same voter even after its vote allowance is exhausted.
            let (_, mut certificates) = Inbox::register(&mut routes, 2).await;
            let mut certificate_counts = vec![0; voters.len()];
            let _ = other.send(2, Recipients::One(local.clone()), vec![6, 7], true);
            certificates
                .buffer(&voters, &mut certificate_counts, 2)
                .await;
            assert_eq!(certificates.recv().await.unwrap().1.as_ref(), [6, 7]);

            // A second vote arrives while the node persists the proof. Neither
            // the old epoch nor a later one may supply votes to epoch one.
            send(0, 20);
            send(1, 11);
            send(3, 30);
            assert_eq!(backup.recv().await.unwrap().0, 3);

            // Simplex receives the saved prefix before the queued and live votes.
            send(1, 12);
            for value in [1, 2, 3, 4, 10, 11, 12] {
                let (peer, bytes) = epoch.recv().await.unwrap();
                assert_eq!(&peer, if value < 10 { &noisy } else { &leader });
                assert_eq!(bytes.as_ref(), [value]);
            }
        });
    }
}
