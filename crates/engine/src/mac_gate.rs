//! Bind MAC authorization to the same coded block that Simplex votes on.
//!
//! All 50 voters use the coded-MAC voting namespace. Only a self-proposal can
//! skip the follower gate. Under f <= 9, a verified 34-vote notarization
//! therefore witnesses at least 24 honest follower checks of the 41 reports.
//! Certification still checks execution and durable availability through
//! marshal. It must not depend on recovering ephemeral reports after restart.

#[cfg(test)]
mod tests;

use crate::{
    prefetch::Prefetch,
    types::{EngineActivity, EngineBlock, EngineCommitment, ShardsMailbox},
};
use commonware_actor::Feedback;
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Handoff, Relay, Reporter,
    simplex::{
        Plan,
        elector::Terms,
        marshal::coding::types::{coding_config_for_participants, hash_context},
        types::{Activity, Context},
    },
    types::Round,
};
use commonware_cryptography::{Committable, Digestible, Hasher, PublicKey};
use commonware_macros::select;
use commonware_runtime::Spawner;
use commonware_utils::{channel::oneshot, sync::Mutex};
use constantinople_primitives::{
    approval::Fallback,
    epoch::{EpochConfig, Schedule},
};
use futures::{
    FutureExt as _,
    future::{BoxFuture, Shared},
};
use rand::CryptoRng;
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

type Decision = Shared<BoxFuture<'static, Option<bool>>>;
type Check<H, P> = dyn Fn(EngineCommitment<H, P>, EngineBlock<H, P>, bool) -> BoxFuture<'static, Option<bool>>
    + Send
    + Sync;

/// The validator's private column and report service. Called once per local
/// proposal or reconstructed candidate, never from state sync or replay.
pub struct MacGate<H: Hasher, P: PublicKey> {
    pub(crate) fallback: Arc<Fallback>,
    check: Arc<Check<H, P>>,
}

impl<H: Hasher, P: PublicKey> MacGate<H, P> {
    /// The Boolean argument marks the local block producer. Return Some(true)
    /// only for positive authentication, Some(false) for an invalid proposal,
    /// and None when the network has not supplied enough information.
    pub fn new<F, Fut>(fallback: Arc<Fallback>, check: F) -> Self
    where
        F: Fn(EngineCommitment<H, P>, EngineBlock<H, P>, bool) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<bool>> + Send + 'static,
    {
        Self {
            fallback,
            check: Arc::new(move |c, b, own| check(c, b, own).boxed()),
        }
    }
}

/// Own proposals keep private columns in memory through Rayon's selection
/// and the encoder. The relay consumes the entry on Prepare or Propose. A
/// replacement candidate has a different header, even at the same round.
pub(crate) struct Proposals<H: Hasher, P: PublicKey>(Arc<Mutex<VecDeque<EngineBlock<H, P>>>>);

impl<H: Hasher, P: PublicKey> Clone for Proposals<H, P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<H: Hasher, P: PublicKey> Proposals<H, P> {
    pub(crate) fn new() -> Self {
        Self(Arc::default())
    }

    pub(crate) fn insert(&self, block: EngineBlock<H, P>) {
        let mut q = self.0.lock();
        // The leader holds one candidate before publishing its commitment.
        // Retain replacements briefly if an abandoned encode finishes late.
        if q.len() >= 4 {
            q.pop_front();
        }
        q.push_back(block);
    }

    fn take(&self, round: Round, c: EngineCommitment<H, P>) -> Option<EngineBlock<H, P>> {
        let mut q = self.0.lock();
        let i = q
            .iter()
            .position(|b| b.header.context.round == round && b.digest() == c.block())?;
        q.remove(i)
    }
}

struct Job<H: Hasher, P: PublicKey> {
    round: Round,
    payload: EngineCommitment<H, P>,
    own: bool,
    incomplete: Arc<AtomicBool>,
    result: Decision,
}

struct Worker<E, H: Hasher, P: PublicKey> {
    context: E,
    service: MacGate<H, P>,
    proposals: Proposals<H, P>,
    shards: ShardsMailbox<H, P>,
    limit: usize,
    jobs: Mutex<VecDeque<Job<H, P>>>,
}

impl<E: Spawner, H: Hasher, P: PublicKey> Worker<E, H, P> {
    fn start(
        &self,
        round: Round,
        leader: P,
        payload: EngineCommitment<H, P>,
        proposal: Option<EngineBlock<H, P>>,
    ) -> Decision {
        let own = proposal.is_some();
        let incomplete = Arc::new(AtomicBool::new(false));
        let (mut send, recv) = oneshot::channel();
        let result = recv.map(|value| value.ok().flatten()).boxed().shared();
        {
            let mut jobs = self.jobs.lock();
            if let Some(i) = jobs
                .iter()
                .position(|j| j.round == round && j.payload == payload)
            {
                let job = &jobs[i];
                // A speculative subscription may close before the ordinary
                // verification arrives. A missing result is never a verdict.
                if (!own || job.own) && !job.incomplete.load(Ordering::Acquire) {
                    return job.result.clone();
                }
                jobs.remove(i);
            }
            if jobs.len() >= self.limit {
                jobs.pop_front();
            }
            jobs.push_back(Job {
                round,
                payload,
                own,
                incomplete: incomplete.clone(),
                result: result.clone(),
            });
        }

        let block = (!own).then(|| self.shards.subscribe(payload));
        let check = self.service.check.clone();
        self.context.child("reports").spawn(move |_| async move {
            let work = async move {
                let candidate = if let Some(block) = proposal {
                    block
                } else {
                    // Only the RS-reconstructed body from the verified shard
                    // cache can start a report. Never use a round-only lookup.
                    let coded = block?.await.ok()?;
                    if coded.commitment() != payload {
                        return Some(false);
                    }
                    coded.inner().clone()
                };
                let context = &candidate.header.context;
                if context.round != round
                    || context.leader != leader
                    || candidate.digest() != payload.block()
                    || hash_context::<H, _>(context) != payload.context()
                {
                    return Some(false);
                }
                check(payload, candidate, own).await
            };
            // A prefetched view can still be live after an arbitrary delay.
            // Its bounded slot, consensus progress and the actual verify
            // receiver own its lifetime. Journal commits run independently.
            select! {
                _ = send.closed() => {},
                verdict = work => {
                    if verdict.is_none() {
                        incomplete.store(true, Ordering::Release);
                    }
                    let _ = send.send(verdict);
                },
            }
        });
        result
    }
}

struct Active<E, H: Hasher, P: PublicKey, V: EpochConfig> {
    worker: Arc<Worker<E, H, P>>,
    prefetch: Prefetch<H, P, V>,
}

pub(crate) struct Gated<E, H: Hasher, P: PublicKey, V: EpochConfig, A> {
    inner: A,
    active: Option<Active<E, H, P, V>>,
}

impl<E, H: Hasher, P: PublicKey, V: EpochConfig, A: Clone> Clone for Gated<E, H, P, V, A> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            active: self.active.as_ref().map(|active| Active {
                worker: active.worker.clone(),
                prefetch: active.prefetch.clone(),
            }),
        }
    }
}

impl<E: Spawner + CryptoRng, H: Hasher, P: PublicKey, V: EpochConfig, A> Gated<E, H, P, V, A> {
    pub(crate) fn new(
        mut context: E,
        inner: A,
        service: Option<MacGate<H, P>>,
        proposals: Proposals<H, P>,
        shards: ShardsMailbox<H, P>,
        provider: Schedule<P, V>,
        terms: Terms,
    ) -> Self {
        let active = service.map(|service| {
            let mut seed = [0u8; 32];
            context.fill_bytes(&mut seed);
            let limit = 2
                * (usize::try_from(terms.optimistic_views().get())
                    .unwrap()
                    .max(1)
                    + 2);
            let worker = Arc::new(Worker {
                context,
                service,
                proposals,
                shards: shards.clone(),
                limit,
                jobs: Mutex::new(VecDeque::new()),
            });
            let launch = worker.clone();
            let prefetch = Prefetch::new(
                provider,
                shards,
                terms,
                Arc::new(move |round, leader, payload| {
                    drop(launch.start(round, leader, payload, None));
                }),
                seed,
            );
            Active { worker, prefetch }
        });
        Self { inner, active }
    }
}

impl<E, H, P, V, A> Automaton for Gated<E, H, P, V, A>
where
    E: Spawner,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    A: Automaton<Digest = EngineCommitment<H, P>, Context = Context<EngineCommitment<H, P>, P>>,
{
    type Context = A::Context;
    type Digest = A::Digest;

    #[allow(clippy::async_yields_async)]
    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        self.inner.propose(context).await
    }

    #[allow(clippy::async_yields_async)]
    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let assigned = self.inner.verify(context.clone(), payload).await;
        let Some(active) = &mut self.active else {
            return assigned;
        };
        if payload == context.parent.1 {
            // Marshal independently checks an already-certified epoch boundary.
            return assigned;
        }
        // The inner check runs asynchronously. Never let an unbound context
        // become the root of our speculative reconstruction window.
        if payload.context() != hash_context::<H, _>(&context)
            || payload.config()
                != coding_config_for_participants(constantinople_auth::local::VALIDATORS as u16)
        {
            let (reject, rx) = oneshot::channel();
            let _ = reject.send(false);
            return rx;
        }
        let round = context.round;
        let leader = context.leader;
        active.prefetch.anchor(round, leader.clone(), payload);
        let decision = active.worker.start(round, leader, payload, None);
        let (mut tx, rx) = oneshot::channel();
        active
            .worker
            .context
            .child("vote_gate")
            .spawn(move |_| async move {
                let ready = async move {
                    match assigned.await {
                        Ok(true) => decision.await,
                        Ok(false) => Some(false),
                        Err(_) => None,
                    }
                };
                select! {
                    _ = tx.closed() => {},
                    result = ready => match result {
                        Some(approved) => { let _ = tx.send(approved); }
                        // Transient missing reports are not negative validation.
                        None => tx.closed().await,
                    },
                }
            });
        rx
    }
}

impl<E, H, P, V, A> CertifiableAutomaton for Gated<E, H, P, V, A>
where
    E: Spawner,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    A: CertifiableAutomaton<
            Digest = EngineCommitment<H, P>,
            Context = Context<EngineCommitment<H, P>, P>,
        >,
{
    #[allow(clippy::async_yields_async)]
    async fn prepare(
        &mut self,
        context: Self::Context,
    ) -> oneshot::Receiver<Handoff<Self::Digest>> {
        self.inner.prepare(context).await
    }

    #[allow(clippy::async_yields_async)]
    async fn certify(&mut self, round: Round, payload: Self::Digest) -> oneshot::Receiver<bool> {
        self.inner.certify(round, payload).await
    }
}

impl<E, H, P, V, A> Relay for Gated<E, H, P, V, A>
where
    E: Spawner,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    A: Relay<Digest = EngineCommitment<H, P>, Name = P, Plan = Plan<P>>,
{
    type Digest = EngineCommitment<H, P>;
    type Name = P;
    type Plan = Plan<P>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Plan<P>) -> Feedback {
        if let Some(active) = &self.active
            && let Plan::Propose { round } | Plan::Prepare { round } = &plan
            && let Some(block) = active.worker.proposals.take(*round, payload)
        {
            let leader = block.header.context.leader.clone();
            drop(active.worker.start(*round, leader, payload, Some(block)));
        }
        self.inner.broadcast(payload, plan)
    }
}

impl<E, H, P, V, A> Reporter for Gated<E, H, P, V, A>
where
    E: Spawner,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
    A: Reporter<Activity = EngineActivity<P, V, H>>,
{
    type Activity = EngineActivity<P, V, H>;
    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Some(active) = &mut self.active {
            match &activity {
                Activity::Finalization(cert) => {
                    active.worker.jobs.lock().retain(|j| j.round > cert.round());
                }
                Activity::Nullification(cert) => {
                    active
                        .worker
                        .jobs
                        .lock()
                        .retain(|j| j.round != cert.round());
                }
                Activity::Notarize(_) => {
                    let _ = active.prefetch.report(activity.clone());
                }
                _ => {}
            }
        }
        self.inner.report(activity)
    }
}
