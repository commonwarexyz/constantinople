//! Marshal delivers the last block of each epoch. Its direct finalization
//! authenticates the next voting tree and becomes the next genesis.
//!
//! ```text
//!   epoch e      last block -> persist finalization -> acknowledge to marshal
//!   epoch e + 1                    +-> genesis payload, fresh vote journal
//! ```

mod votes;

use self::votes::Inbox;
use crate::types::{EngineBlock, EngineCommitment, EngineFinalization, EngineMarshalMailbox};
use commonware_actor::Feedback;
use commonware_codec::MaxEncodeSize;
use commonware_consensus::{
    Heightable, Reporter,
    simplex::{
        Floor,
        marshal::Update,
        types::{Certificate, Vote},
    },
    types::{Epoch, Height},
};
use commonware_cryptography::{Digestible, Hasher, PublicKey, certificate::Provider};
use commonware_macros::select;
use commonware_p2p::{
    Receiver, Sender,
    utils::mux::{Builder, Muxer, SubReceiver, SubSender},
};
use commonware_parallel::Sequential;
use commonware_runtime::{Handle, Spawner};
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::{
    Acknowledgement, acknowledgement::Exact, channel::mpsc, fixed_bytes, sequence::FixedBytes,
    vec::NonEmptyVec,
};
use constantinople_primitives::epoch::{
    Checkpoint, EpochConfig, Schedule, VoteScheme, is_boundary,
};
use rand::CryptoRng;
use std::time::Duration;
use tracing::info;

type Delivery<H> = (Height, <H as Hasher>::Digest, Option<Checkpoint>, Exact);
type Channel<S, P> = (SubSender<S>, SubReceiver<P>);
type BufferedChannel<S, P> = (SubSender<S>, Inbox<P>);
type Start<H, P, V> = Floor<VoteScheme<P, V>, EngineCommitment<H, P>>;
const ANCHOR: FixedBytes<1> = fixed_bytes!("01");

pub(super) struct Boundary<H: Hasher, P: PublicKey> {
    deliveries: mpsc::UnboundedSender<Delivery<H>>,
    marker: std::marker::PhantomData<P>,
}

impl<H: Hasher, P: PublicKey> Clone for Boundary<H, P> {
    fn clone(&self) -> Self {
        Self {
            deliveries: self.deliveries.clone(),
            marker: std::marker::PhantomData,
        }
    }
}

impl<H: Hasher, P: PublicKey> Boundary<H, P> {
    pub(super) fn channel() -> (Self, mpsc::UnboundedReceiver<Delivery<H>>) {
        let (deliveries, rx) = mpsc::unbounded_channel();
        (
            Self {
                deliveries,
                marker: std::marker::PhantomData,
            },
            rx,
        )
    }
}

impl<H: Hasher, P: PublicKey> Reporter for Boundary<H, P> {
    type Activity = Update<EngineBlock<H, P>>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = activity {
            if !is_boundary(block.height().get()) {
                ack.acknowledge();
            } else if self
                .deliveries
                .send((
                    block.height(),
                    block.digest(),
                    block.inner().header.next_epoch,
                    ack,
                ))
                .is_err()
            {
                return Feedback::Closed;
            }
        }
        Feedback::Ok
    }
}

pub(super) struct Epochs<E: Context, H: Hasher, P: PublicKey, V: EpochConfig> {
    context: E,
    pub(super) schedule: Schedule<P, V>,
    metadata: Metadata<E, FixedBytes<1>, (bool, EngineFinalization<P, V, H>)>,
    pub(super) epoch: Epoch,
    floor: Start<H, P, V>,
}

impl<E: Context + Spawner + CryptoRng, H: Hasher, P: PublicKey, V: EpochConfig> Epochs<E, H, P, V> {
    pub(super) async fn recover(
        context: E,
        partition: &str,
        schedule: Schedule<P, V>,
        genesis: EngineCommitment<H, P>,
        sync: Option<&EngineFinalization<P, V, H>>,
    ) -> Self {
        // State sync may start in the middle of an epoch. Keep its floor after
        // sync completes, until a signed boundary supersedes it.
        let mut metadata = Metadata::<_, _, (bool, EngineFinalization<P, V, H>)>::init(
            context.child("anchor"),
            metadata::Config {
                partition: format!("{partition}-epoch-anchor"),
                codec_config: ((), schedule.participants().len()),
            },
        )
        .await
        .expect("open epoch anchor");
        if let Some(proof) = sync
            && metadata.get(&ANCHOR).is_none_or(|(boundary, saved)| {
                let epoch = saved.round().epoch();
                proof.round().epoch() > epoch || (!boundary && proof.round() > saved.round())
            })
        {
            metadata = metadata
                .put_sync(ANCHOR, (false, proof.clone()))
                .await
                .expect("persist sync floor");
        }

        // A checkpoint may already be durable when marshal replays its block.
        let (epoch, floor) = match metadata.get(&ANCHOR) {
            None => (Epoch::zero(), Floor::Genesis(genesis)),
            Some((false, proof)) => (proof.round().epoch(), Floor::Finalized(proof.clone())),
            Some((true, proof)) => (
                proof.round().epoch().next(),
                Floor::Genesis(proof.proposal.payload),
            ),
        };
        Self {
            context,
            schedule,
            metadata,
            epoch,
            floor,
        }
    }

    pub(super) fn start<S, R, F>(
        self,
        marshal: EngineMarshalMailbox<H, P, V>,
        mut deliveries: mpsc::UnboundedReceiver<Delivery<H>>,
        votes: (S, R),
        certificates: (S, R),
        resolver: (S, R),
        launch: F,
    ) -> Handle<()>
    where
        S: Sender<Name = P>,
        R: Receiver<Name = P>,
        F: Fn(
                E,
                Epoch,
                Start<H, P, V>,
                BufferedChannel<S, P>,
                BufferedChannel<S, P>,
                Channel<S, P>,
            ) -> Handle<()>
            + Send
            + 'static,
    {
        let Self {
            context,
            schedule,
            mut metadata,
            mut epoch,
            mut floor,
        } = self;
        context.spawn(move |mut context| async move {
            let checkpoints = schedule.checkpoints();
            let participants = schedule.participants();

            // Messages for a future epoch tell a lagging node who can supply
            // the missing boundary even after the old voters have stopped.
            let (mux, mut votes, mut backup_votes) = Muxer::builder(context.child("votes"), votes.0, votes.1).with_backup().build();
            mux.start();
            let (mux, mut certificates, mut backup_certificates) = Muxer::builder(context.child("certificates"), certificates.0, certificates.1).with_backup().build();
            mux.start();
            let (mux, mut resolver) = Muxer::new(context.child("resolver"), resolver.0, resolver.1);
            mux.start();

            // Register the initial epoch, including a floor recovered after a crash.
            let mut vote_channel = Inbox::register(&mut votes, epoch.get()).await;
            let mut certificate_channel = Inbox::register(&mut certificates, epoch.get()).await;
            let max_certificate = Certificate::<VoteScheme<P, V>, EngineCommitment<H, P>>::max_encode_size(
                u32::try_from(participants.len()).expect("voter count must fit in u32"),
            );
            let max_vote = Vote::<VoteScheme<P, V>, EngineCommitment<H, P>>::MAX_ENCODE_SIZE;
            loop {
                // The final registration only authenticates the last handoff.
                let id = epoch.get();
                let Some(next) = checkpoints.get(id as usize + 1) else {
                    info!(%epoch, "reached the end of the configured voting schedule");
                    return;
                };
                let last = Height::new(checkpoints[id as usize].boundary().unwrap());

                // A peer can propose as soon as it persists the boundary. Open
                // both routes before this epoch can finalize that block.
                let (vote_sender, mut next_votes) = Inbox::register(&mut votes, next.epoch).await;
                let (certificate_sender, mut next_certificates) =
                    Inbox::register(&mut certificates, next.epoch).await;
                let mut vote_counts = vec![0; participants.len()];
                let mut certificate_counts = vec![0; participants.len()];

                // Only the current epoch has a running voter.
                let resolver_channel = resolver.register(id).await.expect("register resolver");
                let mut engine = launch(
                    context.child("simplex").with_attribute("epoch", epoch), epoch, floor,
                    vote_channel, certificate_channel, resolver_channel,
                );
                info!(%epoch, %last, "started Simplex");

                // After a crash between persistence and acknowledgement the
                // previous boundary can be delivered again.
                let (digest, ack) = loop {
                    let (other, (sender, _)) = select! {
                        stopped = &mut engine => panic!("Simplex {epoch} stopped: {stopped:?}"),
                        delivery = deliveries.recv() => {
                            let Some((height, digest, checkpoint, ack)) = delivery else { return };
                            if height < last {
                                ack.acknowledge();
                                continue;
                            }
                            assert_eq!(height, last, "skipped epoch boundary");
                            assert_eq!(checkpoint.as_ref(), Some(next), "unexpected next committee");
                            break (digest, ack);
                        },
                        vote = next_votes.buffer(participants, &mut vote_counts, max_vote) => (next.epoch, vote),
                        vote = backup_votes.recv() => vote.expect("vote mux stopped"),
                        cert = next_certificates.buffer(participants, &mut certificate_counts, max_certificate) => (next.epoch, cert),
                        cert = backup_certificates.recv() => cert.expect("certificate mux stopped"),
                    };
                    if other > id {
                        marshal.hint_finalized(last, NonEmptyVec::new(sender));
                    }
                };

                // Backfill can deliver ancestors before their direct proofs.
                // Hold this block's acknowledgement until its proof is durable.
                let proof = loop {
                    if let Some(proof) = marshal.get_finalization(last).await {
                        break proof;
                    }
                    marshal.hint_finalized(last, NonEmptyVec::try_from(participants.as_ref()).unwrap());
                    context.sleep(Duration::from_millis(100)).await;
                };
                assert_eq!(proof.round().epoch(), epoch);
                assert_eq!(proof.proposal.payload.block(), digest);
                assert!(proof.verify(&mut context, schedule.verifier(epoch).unwrap().as_ref(), &Sequential));
                floor = Floor::Genesis(proof.proposal.payload);
                metadata = metadata.put_sync(ANCHOR, (true, proof)).await.expect("persist signed boundary");
                engine.abort();
                ack.acknowledge();
                epoch = epoch.next();
                vote_channel = (vote_sender, next_votes);
                certificate_channel = (certificate_sender, next_certificates);
            }
        })
    }
}
