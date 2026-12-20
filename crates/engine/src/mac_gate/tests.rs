//! Exercise the boundary between the shard check, the independent approval
//! task and certification. The validator tests cover the report collection.

use super::*;
use commonware_consensus::{
    simplex::{
        marshal::coding::shards,
        types::{Finalization, Finalize, Proposal},
    },
    types::{Epoch, View},
};
use commonware_cryptography::{Digest as _, certificate::Roster as _};
use commonware_cryptography_blake3::Blake3;
use commonware_p2p::utils::{StaticProvider, mocks::NoopBlocker};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
use commonware_utils::{NZUsize, channel::fallible::OneshotExt as _};
use constantinople_primitives::{
    BlockCfg,
    epoch::{CODED_MAC_NAMESPACE, Identity, VoteTree},
    fixtures::{Committee, rosters},
};
use std::{sync::LazyLock, time::Duration};

type Payload = EngineCommitment<Blake3, Identity>;
type Ctx = Context<Payload, Identity>;
type Gate = Gated<deterministic::Context, Blake3, Identity, VoteTree, Inner>;

static COMMITTEE: LazyLock<Committee> = LazyLock::new(|| Committee::new(0));
static PROVIDER: LazyLock<Schedule<Identity, VoteTree>> = LazyLock::new(|| {
    Schedule::new(
        CODED_MAC_NAMESPACE,
        rosters(COMMITTEE.signers[0].participants().as_ref(), 0),
    )
    .unwrap()
});

#[derive(Clone)]
struct Inner {
    assigned: bool,
    certify: bool,
    finalized: bool,
}

fn ready<T>(value: T) -> oneshot::Receiver<T> {
    let (tx, rx) = oneshot::channel();
    tx.send_lossy(value);
    rx
}

#[allow(clippy::async_yields_async)]
impl Automaton for Inner {
    type Digest = Payload;
    type Context = Ctx;

    async fn propose(&mut self, _: Ctx) -> oneshot::Receiver<Payload> {
        unreachable!()
    }

    async fn verify(&mut self, _: Ctx, _: Payload) -> oneshot::Receiver<bool> {
        ready(self.assigned)
    }
}

#[allow(clippy::async_yields_async)]
impl CertifiableAutomaton for Inner {
    async fn certify(&mut self, _: Round, _: Payload) -> oneshot::Receiver<bool> {
        ready(self.certify)
    }
}

impl Reporter for Inner {
    type Activity = EngineActivity<Identity, VoteTree, Blake3>;
    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.finalized |= matches!(activity, Activity::Finalization(_));
        Feedback::Ok
    }
}

// A real shard mailbox, with no background traffic. Each test supplies the
// exact pending decision that a prefetched reconstruction would produce.
fn gate(ctx: &deterministic::Context) -> Gate {
    let (_, mailbox): (_, ShardsMailbox<Blake3, Identity>) = shards::Engine::new(
        ctx.child("shards"),
        shards::Config {
            verifier_provider: PROVIDER.clone(),
            blocker: NoopBlocker::default(),
            block_codec_config: BlockCfg::default(),
            strategy: Sequential,
            mailbox_size: NZUsize!(16),
            peer_buffer_size: NZUsize!(16),
            records: NZUsize!(6),
            peer_provider: StaticProvider::new(0, PROVIDER.participants().clone()),
        },
    );
    Gated::new(
        ctx.child("test"),
        Inner {
            assigned: true,
            certify: true,
            finalized: false,
        },
        Some(MacGate::new(Arc::default(), |_, _, _| async {
            panic!("unexpected report task")
        })),
        Proposals::new(),
        mailbox,
        PROVIDER.clone(),
        Terms::rotating(),
    )
}

fn payload(view: u64, root: u8) -> (Ctx, Payload) {
    let ctx = Context {
        round: Round::new(Epoch::zero(), View::new(view)),
        leader: PROVIDER.participants()[0].clone(),
        parent: (View::new(view - 1), Payload::EMPTY),
    };
    let c = Payload::from((
        Blake3::hash(&[b"same header"]),
        Blake3::hash(&[&[root]]),
        hash_context::<Blake3, _>(&ctx),
        coding_config_for_participants(50),
    ));
    (ctx, c)
}

fn pending(gate: &Gate, round: Round, payload: Payload) -> oneshot::Sender<Option<bool>> {
    let (tx, rx) = oneshot::channel();
    gate.active
        .as_ref()
        .unwrap()
        .worker
        .jobs
        .lock()
        .push_back(Job {
            round,
            payload,
            own: false,
            incomplete: Arc::default(),
            result: rx.map(|v| v.ok().flatten()).boxed().shared(),
        });
    tx
}

#[test]
fn follower_needs_both_checks_for_the_exact_coding_root_even_after_a_delay() {
    deterministic::Runner::default().start(|ctx| async move {
        let mut gate = gate(&ctx);
        let (context, a) = payload(2, 1);
        let (_, b) = payload(2, 2);
        assert_eq!(a.block(), b.block());
        assert_ne!(a, b);
        pending(&gate, context.round, a).send_lossy(Some(true));
        let delayed = pending(&gate, context.round, b);
        ctx.sleep(Duration::from_secs(9)).await;
        let mut verify = gate.verify(context.clone(), b).await;
        ctx.sleep(Duration::from_millis(1)).await;
        assert!(futures::poll!(&mut verify).is_pending());
        delayed.send_lossy(Some(false));
        assert!(!verify.await.unwrap());
        assert!(gate.verify(context.clone(), a).await.await.unwrap());
        gate.inner.assigned = false;
        assert!(!gate.verify(context.clone(), a).await.await.unwrap());
        gate.inner.assigned = true;
        let (_, wrong) = payload(3, 1);
        assert!(!gate.verify(context, wrong).await.await.unwrap());
    });
}

#[test]
fn finalization_overtakes_unavailable_reports_and_cold_reproposal_delegates() {
    deterministic::Runner::default().start(|ctx| async move {
        let mut live = gate(&ctx.child("old"));
        let (context, block) = payload(3, 1);
        let round = context.round;
        pending(&live, round, block).send_lossy(None);
        let mut verify = live.verify(context.clone(), block).await;
        ctx.sleep(Duration::from_millis(1)).await;
        assert!(futures::poll!(&mut verify).is_pending());
        // A notarization can arrive before this follower has all the reports.
        // The inner certification result is still mandatory in both directions.
        live.inner.certify = false;
        assert!(!live.certify(round, block).await.await.unwrap());
        live.inner.certify = true;
        assert!(live.certify(round, block).await.await.unwrap());
        let proposal = Proposal::new(round, context.parent.0, block);
        let votes = COMMITTEE
            .signers
            .iter()
            .map(|s| Finalize::sign(s, proposal.clone()).unwrap())
            .collect::<Vec<_>>();
        let finalization = Finalization::from_finalizes(
            &COMMITTEE.signers[0],
            commonware_utils::non_empty![@&votes],
            &Sequential,
        )
        .unwrap();
        let _ = live.report(Activity::Finalization(finalization));
        assert!(live.inner.finalized);
        assert!(live.active.as_ref().unwrap().worker.jobs.lock().is_empty());
        assert!(futures::poll!(&mut verify).is_pending());
        drop(verify);
        drop(live);
        let mut cold = gate(&ctx.child("new"));
        let next = Context {
            round: Round::new(Epoch::zero(), View::new(4)),
            leader: PROVIDER.participants()[1].clone(),
            parent: (round.view(), block),
        };
        // Marshal checks whether this is a certified epoch boundary. No report
        // cache is present after the restart, and the new proposer differs.
        for valid_boundary in [false, true] {
            cold.inner.assigned = valid_boundary;
            assert_eq!(
                cold.verify(next.clone(), block).await.await.unwrap(),
                valid_boundary
            );
        }
        assert!(cold.active.as_ref().unwrap().worker.jobs.lock().is_empty());
    });
}
