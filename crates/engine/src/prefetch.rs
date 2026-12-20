//! Speculative shard gathering for stable-leader proposals.
//!
//! Simplex's batcher reports a peer's notarize vote as soon as it admits it, before it verifies
//! the signature (`Round::accept_vote` reports, then hands the vote to the verifier). The voter
//! verifies proposals one at a time, so a stable leader's later proposals can wait behind the
//! current one. [`Prefetch`] starts reconstructing those proposals early, and only for votes it
//! authenticates itself:
//!
//! - The trusted anchor is the latest round the voter passed to the ordinary
//!   `Automaton::verify`, recorded through [`Prefetch::anchor`] alone. Observations never move it.
//! - A vote is considered only within `(anchor, anchor + ahead]` of the anchor's epoch and term,
//!   where `ahead = min(optimistic_views, MAX_AHEAD - 1) + 1`. A term start is never considered.
//! - The signer must be the round-robin leader of the vote's round, which must equal the anchor's
//!   validated leader. The signature is checked against the epoch's voting scheme.
//! - The proposal must name the previous view as its parent, as every intra-term proposal must.
//!   The parent commitment is the anchor's payload or a commitment this hook already gathered at
//!   the previous view on a chain back to the anchor. The commitment must carry the epoch's
//!   participant coding configuration and the context digest of
//!   `(round, leader, (parent view, parent commitment))`. A re-proposal can never match.
//! - Each round gathers at most one commitment, once. A rejected, forked, or displaced round stays
//!   closed. Rounds at or below the anchor are dropped and never admitted again.
//!
//! Only then does it call `shards.gather(commitment, round)` and the observer. The ordinary
//! verification and certification paths, and their gates, are unchanged. A gathered proposal is
//! leader-signed and context-bound, but the voter may never verify it.
//!
//! [`Prefetch::anchor`] does no cryptography. Signature checks run on reporting tasks outside the
//! state lock, at most [`VERIFY_BUDGET`] per report and at most one per round. State holds at most
//! `ahead` pending votes and `ahead` round records.

use crate::types::{EngineActivity, EngineCommitment, ShardsMailbox};
use commonware_actor::Feedback;
use commonware_coding::Config as CodingConfig;
use commonware_consensus::{
    Reporter,
    simplex::{
        elector::{Config as _, Elector as _, RoundRobin, RoundRobinElector, Terms},
        marshal::coding::types::{coding_config_for_participants, hash_context},
        types::{Activity, Context, Notarize},
    },
    types::{Epoch, Round, TermLength, View},
};
use commonware_cryptography::{
    Digest as _, Hasher, PublicKey,
    certificate::{Provider, Roster},
};
use commonware_cryptography_blake3::Blake3;
use commonware_parallel::Sequential;
use commonware_utils::{
    NonZeroDuration,
    ordered::{Quorum as _, Set},
    sync::Mutex,
};
use constantinople_primitives::epoch::{EpochConfig, Schedule, VoteScheme};
use rand::{SeedableRng, rngs::StdRng};
use std::{collections::BTreeMap, sync::Arc};
use tracing::{debug, info};

/// Hard cap on how many views past the anchor may be gathered speculatively.
const MAX_AHEAD: u64 = 32;

/// Signature checks one report may run.
const VERIFY_BUDGET: usize = 2;

/// Called after a speculative gather with the round, its leader and the commitment.
pub(crate) type Observe<H, P> = dyn Fn(Round, P, EngineCommitment<H, P>) + Send + Sync;

type Gather<H, P> = dyn Fn(EngineCommitment<H, P>, Round) + Send + Sync;
type Verifier<P, V> = dyn Fn(Epoch) -> Option<Arc<VoteScheme<P, V>>> + Send + Sync;
type Vote<H, P, V> = Notarize<VoteScheme<P, V>, EngineCommitment<H, P>>;

/// Authenticated, bounded proposal prefetch for the coded-MAC stable-leader deployment.
pub(crate) struct Prefetch<H: Hasher, P: PublicKey, V: EpochConfig> {
    inner: Arc<Inner<H, P, V>>,
}

impl<H: Hasher, P: PublicKey, V: EpochConfig> Clone for Prefetch<H, P, V> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// Configuration fixed when the hook is built. `None` disables the hook.
struct Geometry<P: PublicKey, V: EpochConfig> {
    elector: RoundRobinElector<VoteScheme<P, V>>,
    participants: usize,
    term_length: TermLength,
    ahead: u64,
    coding: CodingConfig,
}

struct Inner<H: Hasher, P: PublicKey, V: EpochConfig> {
    geometry: Option<Geometry<P, V>>,
    verifier: Box<Verifier<P, V>>,
    gather: Box<Gather<H, P>>,
    observe: Arc<Observe<H, P>>,
    rng: Mutex<StdRng>,
    state: Mutex<State<H, P, V>>,
}

/// The validated chain root: the latest anchor.
struct Root<H: Hasher, P: PublicKey> {
    round: Round,
    leader: P,
    payload: EngineCommitment<H, P>,
}

/// What one round has done. A round with a record never gathers again.
enum Slot<H: Hasher, P: PublicKey> {
    /// The signature check is running outside the lock.
    Verifying {
        parent: EngineCommitment<H, P>,
        commitment: EngineCommitment<H, P>,
    },
    /// Gathered, and a link of the chain from the current root.
    Gathered {
        parent: EngineCommitment<H, P>,
        commitment: EngineCommitment<H, P>,
    },
    /// Rejected, superseded by a fork, or cut off from the root.
    Closed,
}

/// Where a child of a round must attach.
enum Link<H: Hasher, P: PublicKey> {
    Ready(EngineCommitment<H, P>),
    Wait,
    Dead,
}

struct State<H: Hasher, P: PublicKey, V: EpochConfig> {
    /// The highest anchored round. It never decreases.
    floor: Option<Round>,
    /// The anchor at `floor`, if it passed validation.
    root: Option<Root<H, P>>,
    /// Rounds in `(floor, floor + ahead]` that consumed their single attempt.
    slots: BTreeMap<Round, Slot<H, P>>,
    /// Unverified leader votes in the same window waiting for their parent.
    pending: BTreeMap<Round, Vote<H, P, V>>,
}

/// A reserved signature check.
struct Job<H: Hasher, P: PublicKey, V: EpochConfig> {
    vote: Vote<H, P, V>,
    parent: EngineCommitment<H, P>,
    leader: P,
}

impl<H: Hasher, P: PublicKey, V: EpochConfig> Prefetch<H, P, V> {
    /// Builds the hook. It stays inert unless `terms` is a stable term, `provider` is the
    /// coded-MAC schedule, and the committee is large enough to code blocks.
    ///
    /// `seed` must come from the runtime's cryptographic generator. It seeds the generator that
    /// signature checks take. WOTS+C verification ignores it, but a scheme that randomizes
    /// verification must not share a predictable stream.
    pub(crate) fn new(
        provider: Schedule<P, V>,
        shards: ShardsMailbox<H, P>,
        terms: Terms,
        observe: Arc<Observe<H, P>>,
        seed: [u8; 32],
    ) -> Self {
        let geometry = provider
            .coded_macs()
            .then(|| {
                geometry::<P, V>(
                    provider.participants().len(),
                    provider.participants(),
                    terms,
                )
            })
            .flatten();
        if geometry.is_none() {
            info!("speculative proposal gathering disabled");
        }
        Self::from_parts(
            geometry,
            Box::new(move |epoch| provider.verifier(epoch)),
            Box::new(move |commitment, round| shards.gather(commitment, round)),
            observe,
            seed,
        )
    }

    fn from_parts(
        geometry: Option<Geometry<P, V>>,
        verifier: Box<Verifier<P, V>>,
        gather: Box<Gather<H, P>>,
        observe: Arc<Observe<H, P>>,
        seed: [u8; 32],
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                geometry,
                verifier,
                gather,
                observe,
                rng: Mutex::new(StdRng::from_seed(seed)),
                state: Mutex::new(State {
                    floor: None,
                    root: None,
                    slots: BTreeMap::new(),
                    pending: BTreeMap::new(),
                }),
            }),
        }
    }

    /// Records the proposal the voter just passed to the ordinary `verify`.
    ///
    /// Older rounds are ignored. A repeated anchor is a no-op. A different anchor for the same
    /// round replaces the root and cuts every gathered round that does not extend it. An anchor
    /// whose leader, coding configuration, or epoch does not check out disables gathering until
    /// the next valid anchor. Never blocks on cryptography.
    pub(crate) fn anchor(&self, round: Round, leader: P, payload: EngineCommitment<H, P>) {
        let Some(geometry) = &self.inner.geometry else {
            return;
        };
        let valid = payload != EngineCommitment::<H, P>::EMPTY
            && payload.config() == geometry.coding
            && (self.inner.verifier)(round.epoch()).is_some_and(|scheme| {
                let participants = scheme.participants();
                participants.len() == geometry.participants
                    && participants.key(geometry.elector.elect(round, ())) == Some(&leader)
            });
        let root = valid.then_some(Root {
            round,
            leader,
            payload,
        });
        if root.is_none() {
            debug!(%round, "anchor failed validation, speculative gathering paused");
        }
        self.inner.state.lock().anchor(round, root);
    }

    /// Queues a leader vote that passes the cheap checks, then runs pending work.
    fn observe_vote(&self, geometry: &Geometry<P, V>, vote: Vote<H, P, V>) {
        let mut state = self.inner.state.lock();
        state.admit(geometry, vote);
        drop(state);
        self.drain(geometry);
    }

    /// Verifies and gathers pending votes whose parent is known, lowest round first.
    fn drain(&self, geometry: &Geometry<P, V>) {
        for _ in 0..VERIFY_BUDGET {
            let Some((round, job)) = self.inner.state.lock().next_job(geometry) else {
                return;
            };
            let valid = self.verify(&job.vote);
            let commitment = job.vote.proposal.payload;
            let committed =
                self.inner
                    .state
                    .lock()
                    .commit(round, job.parent, commitment, &job.leader, valid);
            if committed {
                debug!(%round, %commitment, "gathering leader proposal speculatively");
                (self.inner.gather)(commitment, round);
                (self.inner.observe)(round, job.leader, commitment);
            }
        }
    }

    fn verify(&self, vote: &Vote<H, P, V>) -> bool {
        let Some(scheme) = (self.inner.verifier)(vote.proposal.round.epoch()) else {
            return false;
        };
        let mut rng = StdRng::from_rng(&mut *self.inner.rng.lock());
        vote.verify(&mut rng, scheme.as_ref(), &Sequential)
    }
}

/// Builds the round-robin elector the deployment's `TermedRoundRobin` builds: unshuffled
/// `RoundRobin<Blake3>` with the same terms.
fn geometry<P: PublicKey, V: EpochConfig>(
    n: usize,
    participants: &Set<P>,
    terms: Terms,
) -> Option<Geometry<P, V>> {
    if terms.length() == TermLength::ONE {
        return None;
    }
    // Coding needs at least one tolerated fault, so four participants.
    let coded = u16::try_from(n).ok().filter(|&n| n >= 4)?;
    let stall = terms.stall_timeout().and_then(NonZeroDuration::new)?;
    let config =
        RoundRobin::<Blake3>::default().with_term(terms.length(), stall, terms.optimistic_views());
    let elector: RoundRobinElector<VoteScheme<P, V>> = config.build(participants);
    if elector.terms() != terms {
        return None;
    }
    Some(Geometry {
        elector,
        participants: n,
        term_length: terms.length(),
        ahead: terms.optimistic_views().get().min(MAX_AHEAD - 1) + 1,
        coding: coding_config_for_participants(coded),
    })
}

impl<H: Hasher, P: PublicKey, V: EpochConfig> Reporter for Prefetch<H, P, V> {
    type Activity = EngineActivity<P, V, H>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Some(geometry) = &self.inner.geometry else {
            return Feedback::Ok;
        };
        match activity {
            Activity::Notarize(vote) => self.observe_vote(geometry, vote),
            _ => self.drain(geometry),
        }
        Feedback::Ok
    }
}

impl<H: Hasher, P: PublicKey, V: EpochConfig> State<H, P, V> {
    fn anchor(&mut self, round: Round, root: Option<Root<H, P>>) {
        if let Some(floor) = self.floor {
            if round < floor {
                return;
            }
            if round == floor {
                let same = match (&self.root, &root) {
                    (Some(old), Some(new)) => {
                        old.leader == new.leader && old.payload == new.payload
                    }
                    (None, None) => true,
                    _ => false,
                };
                if same {
                    return;
                }
            }
            if floor.epoch() != round.epoch() {
                self.slots.clear();
                self.pending.clear();
            }
        }
        self.floor = Some(round);
        self.root = root;

        // Rounds at or below the anchor never gather again.
        let next = Round::new(
            round.epoch(),
            View::new(round.view().get().saturating_add(1)),
        );
        self.slots = self.slots.split_off(&next);
        self.pending = self.pending.split_off(&next);
        if round.view().get() == u64::MAX {
            self.slots.clear();
            self.pending.clear();
        }
        if self.root.is_none() {
            self.pending.clear();
        }

        // Keep only gathered rounds that still extend the root, one view at a time.
        let mut link = self.root.as_ref().map(|root| (root.round, root.payload));
        for (&round, slot) in &mut self.slots {
            let Slot::Gathered { parent, commitment } = *slot else {
                continue;
            };
            if link.is_some_and(|(at, tip)| is_child(at, round) && tip == parent) {
                link = Some((round, commitment));
            } else {
                *slot = Slot::Closed;
            }
        }
    }

    /// Keeps `vote` if it can ever be gathered: same epoch, inside the window, not a term start,
    /// parent at the previous view, signed by the round's elected leader, coded for the
    /// committee, and its round has no record yet.
    fn admit(&mut self, geometry: &Geometry<P, V>, vote: Vote<H, P, V>) {
        let (Some(floor), Some(_)) = (self.floor, &self.root) else {
            return;
        };
        let proposal = &vote.proposal;
        let round = proposal.round;
        let view = round.view().get();
        if round.epoch() != floor.epoch()
            || view <= floor.view().get()
            || view > floor.view().get().saturating_add(geometry.ahead)
            || round.view().is_term_start(geometry.term_length)
            || proposal.parent.get().checked_add(1) != Some(view)
            || vote.attestation.signer != geometry.elector.elect(round, ())
            || proposal.payload == EngineCommitment::<H, P>::EMPTY
            || proposal.payload.config() != geometry.coding
            || self.slots.contains_key(&round)
            || self.pending.contains_key(&round)
        {
            return;
        }
        self.pending.insert(round, vote);
    }

    /// Where a child of `parent` must attach.
    fn link(&self, parent: Round) -> Link<H, P> {
        let Some(root) = &self.root else {
            return Link::Dead;
        };
        if parent == root.round {
            return Link::Ready(root.payload);
        }
        if parent < root.round {
            return Link::Dead;
        }
        match self.slots.get(&parent) {
            Some(Slot::Gathered { commitment, .. }) => Link::Ready(*commitment),
            Some(Slot::Closed) => Link::Dead,
            Some(Slot::Verifying { .. }) | None => Link::Wait,
        }
    }

    /// Takes the lowest pending vote whose parent is known, closes it if its binding is wrong,
    /// and otherwise reserves its round for one signature check.
    fn next_job(&mut self, geometry: &Geometry<P, V>) -> Option<(Round, Job<H, P, V>)> {
        loop {
            let (round, parent) = self.pending.keys().find_map(|&round| {
                let parent = Round::new(round.epoch(), View::new(round.view().get() - 1));
                match self.link(parent) {
                    Link::Wait => None,
                    Link::Ready(commitment) => Some((round, Some(commitment))),
                    Link::Dead => Some((round, None)),
                }
            })?;
            let vote = self.pending.remove(&round).expect("pending vote was found");
            let (Some(parent), Some(root)) = (parent, &self.root) else {
                self.slots.insert(round, Slot::Closed);
                continue;
            };
            let commitment = vote.proposal.payload;
            let context = Context {
                round,
                leader: root.leader.clone(),
                parent: (vote.proposal.parent, parent),
            };
            let bound = round
                .view()
                .same_term(root.round.view(), geometry.term_length)
                && geometry.elector.elect(round, ()) == geometry.elector.elect(root.round, ())
                && commitment != parent
                && commitment != root.payload
                && commitment.context() == hash_context::<H, _>(&context);
            if !bound {
                debug!(%round, %commitment, "leader proposal does not extend the anchor");
                self.slots.insert(round, Slot::Closed);
                continue;
            }
            self.slots
                .insert(round, Slot::Verifying { parent, commitment });
            return Some((
                round,
                Job {
                    vote,
                    parent,
                    leader: context.leader,
                },
            ));
        }
    }

    /// Finishes a reserved check. Gathers only if the round is still reserved for this
    /// commitment and its parent still links to the same root.
    fn commit(
        &mut self,
        round: Round,
        parent: EngineCommitment<H, P>,
        commitment: EngineCommitment<H, P>,
        leader: &P,
        valid: bool,
    ) -> bool {
        let linked = matches!(
            self.link(Round::new(round.epoch(), View::new(round.view().get() - 1))),
            Link::Ready(tip) if tip == parent
        ) && self
            .root
            .as_ref()
            .is_some_and(|root| &root.leader == leader);
        let Some(slot) = self.slots.get_mut(&round) else {
            return false;
        };
        let reserved = matches!(
            slot,
            Slot::Verifying { parent: p, commitment: c } if *p == parent && *c == commitment
        );
        if !reserved {
            return false;
        }
        if valid && linked {
            *slot = Slot::Gathered { parent, commitment };
            true
        } else {
            *slot = Slot::Closed;
            false
        }
    }
}

/// Whether `child` is the next view of `parent` in the same epoch.
fn is_child(parent: Round, child: Round) -> bool {
    parent.epoch() == child.epoch()
        && parent.view().get().checked_add(1) == Some(child.view().get())
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::types::Proposal,
        types::{Participant, ViewDelta},
    };
    use commonware_utils::{NZDuration, NZU32};
    use constantinople_primitives::{
        epoch::{Identity, VoteTree},
        fixtures::Committee,
    };
    use std::{
        sync::{
            LazyLock,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    type H = Blake3;
    type P = Identity;
    type C = EngineCommitment<H, P>;
    type Scheme = VoteScheme<P, VoteTree>;

    const TERM: u32 = 10;
    const OPTIMISTIC: u64 = 2;
    const AHEAD: u64 = OPTIMISTIC + 1;

    // Real WOTS+C signers for epochs 0 and 1 over the same four identities.
    static COMMITTEES: LazyLock<Vec<Committee>> =
        LazyLock::new(|| vec![Committee::new(0), Committee::new(1)]);

    fn terms() -> Terms {
        Terms::stable(
            TermLength::new(NZU32!(TERM)),
            NZDuration!(Duration::from_secs(1)),
            ViewDelta::new(OPTIMISTIC),
        )
    }

    fn participants() -> Set<P> {
        COMMITTEES[0].signers[0].participants().clone()
    }

    struct Harness {
        prefetch: Prefetch<H, P, VoteTree>,
        gathered: Arc<Mutex<Vec<(Round, C)>>>,
        observed: Arc<Mutex<Vec<(Round, P, C)>>>,
        verifications: Arc<AtomicUsize>,
    }

    impl Harness {
        fn new() -> Self {
            let participants = participants();
            Self::with(geometry::<P, VoteTree>(
                participants.len(),
                &participants,
                terms(),
            ))
        }

        fn with(geometry: Option<Geometry<P, VoteTree>>) -> Self {
            let verifiers: Vec<Arc<Scheme>> = COMMITTEES
                .iter()
                .map(|committee| Arc::new(committee.signers[0].clone()))
                .collect();
            let gathered = Arc::new(Mutex::new(Vec::new()));
            let observed = Arc::new(Mutex::new(Vec::new()));
            let verifications = Arc::new(AtomicUsize::new(0));
            let (g, o, v) = (gathered.clone(), observed.clone(), verifications.clone());
            let prefetch = Prefetch::from_parts(
                geometry,
                Box::new(move |epoch: Epoch| {
                    v.fetch_add(1, Ordering::Relaxed);
                    verifiers.get(usize::try_from(epoch.get()).ok()?).cloned()
                }),
                Box::new(move |commitment, round| g.lock().push((round, commitment))),
                Arc::new(move |round, leader, commitment| {
                    o.lock().push((round, leader, commitment))
                }),
                [7; 32],
            );
            Self {
                prefetch,
                gathered,
                observed,
                verifications,
            }
        }

        fn elect(&self, round: Round) -> Participant {
            self.prefetch
                .inner
                .geometry
                .as_ref()
                .unwrap()
                .elector
                .elect(round, ())
        }

        /// The elected leader's identity and signing scheme for `round`.
        fn leader(&self, round: Round) -> (P, &'static Scheme) {
            let index = self.elect(round);
            (
                participants().key(index).unwrap().clone(),
                signer(round.epoch(), index),
            )
        }

        /// Some signer that does not lead `round`.
        fn follower(&self, round: Round) -> &'static Scheme {
            let leader = self.elect(round);
            let other = Participant::new((leader.get() + 1) % 4);
            signer(round.epoch(), other)
        }

        fn report(&self, activity: EngineActivity<P, VoteTree, H>) {
            assert!(matches!(
                self.prefetch.clone().report(activity),
                Feedback::Ok
            ));
        }

        fn gathered(&self) -> Vec<(Round, C)> {
            self.gathered.lock().clone()
        }
    }

    fn signer(epoch: Epoch, index: Participant) -> &'static Scheme {
        COMMITTEES[usize::try_from(epoch.get()).unwrap()]
            .signers
            .iter()
            .find(|scheme| scheme.me().and_then(|me| me.signer()) == Some(index))
            .unwrap()
    }

    fn round(epoch: u64, view: u64) -> Round {
        Round::new(Epoch::new(epoch), View::new(view))
    }

    fn coded(tag: u64, context: &Context<C, P>, config: CodingConfig) -> C {
        let block = H::hash(&[b"block".as_slice(), &tag.to_be_bytes()]);
        let root = H::hash(&[b"root".as_slice(), &tag.to_be_bytes()]);
        C::from((block, root, hash_context::<H, _>(context), config))
    }

    fn config() -> CodingConfig {
        coding_config_for_participants(4)
    }

    /// A commitment bound to `(round, leader, parent)`, as the leader builds it.
    fn child(tag: u64, round: Round, leader: &P, parent: (View, C)) -> C {
        let context = Context {
            round,
            leader: leader.clone(),
            parent,
        };
        coded(tag, &context, config())
    }

    /// A payload the voter verified at `round`.
    fn anchored(tag: u64, round: Round, leader: &P) -> C {
        let grandparent = coded(
            tag + 1000,
            &Context {
                round,
                leader: leader.clone(),
                parent: (View::zero(), C::EMPTY),
            },
            config(),
        );
        child(
            tag,
            round,
            leader,
            (View::new(round.view().get() - 1), grandparent),
        )
    }

    fn vote(
        scheme: &Scheme,
        round: Round,
        parent: u64,
        payload: C,
    ) -> EngineActivity<P, VoteTree, H> {
        Activity::Notarize(
            Notarize::sign(scheme, Proposal::new(round, View::new(parent), payload)).unwrap(),
        )
    }

    /// Anchors view 3 of epoch `epoch` and returns its leader, signer and payload.
    fn anchor_at(h: &Harness, epoch: u64, view: u64) -> (P, &'static Scheme, C) {
        let at = round(epoch, view);
        let (leader, scheme) = h.leader(at);
        let payload = anchored(view, at, &leader);
        h.prefetch.anchor(at, leader.clone(), payload);
        (leader, scheme, payload)
    }

    #[test]
    fn gathers_leader_chain_from_the_anchor() {
        let h = Harness::new();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let c4 = child(4, round(0, 4), &leader, (View::new(3), a3));
        let c5 = child(5, round(0, 5), &leader, (View::new(4), c4));

        h.report(vote(scheme, round(0, 4), 3, c4));
        h.report(vote(scheme, round(0, 5), 4, c5));

        assert_eq!(h.gathered(), vec![(round(0, 4), c4), (round(0, 5), c5)]);
        assert_eq!(
            *h.observed.lock(),
            vec![(round(0, 4), leader.clone(), c4), (round(0, 5), leader, c5)]
        );
    }

    #[test]
    fn forged_leader_attestation_is_reverified_and_consumes_the_round() {
        let h = Harness::new();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let r4 = round(0, 4);
        let c4 = child(4, r4, &leader, (View::new(3), a3));

        // A follower's signature relabelled as the leader's passes every cheap check.
        let Activity::Notarize(mut forged) = vote(h.follower(r4), r4, 3, c4) else {
            unreachable!()
        };
        forged.attestation.signer = h.elect(r4);
        let before = h.verifications.load(Ordering::Relaxed);
        h.report(Activity::Notarize(forged));
        assert!(h.gathered().is_empty());
        assert_eq!(h.verifications.load(Ordering::Relaxed), before + 1);

        // The round had its one attempt, so even the genuine vote is not gathered.
        h.report(vote(scheme, r4, 3, c4));
        assert!(h.gathered().is_empty());
    }

    #[test]
    fn non_leader_votes_are_dropped_before_verification() {
        let h = Harness::new();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let r4 = round(0, 4);
        let c4 = child(4, r4, &leader, (View::new(3), a3));

        let before = h.verifications.load(Ordering::Relaxed);
        h.report(vote(h.follower(r4), r4, 3, c4));
        assert!(h.gathered().is_empty());
        assert_eq!(h.verifications.load(Ordering::Relaxed), before);

        // The follower's vote did not consume the round.
        h.report(vote(scheme, r4, 3, c4));
        assert_eq!(h.gathered(), vec![(r4, c4)]);
    }

    #[test]
    fn wrong_bindings_are_never_gathered() {
        let r4 = round(0, 4);
        type Case = Box<dyn Fn(&P, &P, C) -> (u64, C)>;
        let cases: Vec<(&str, Case)> = vec![
            (
                "control",
                Box::new(move |l, _, a3| (3, child(4, r4, l, (View::new(3), a3)))),
            ),
            (
                "parent commitment",
                Box::new(move |l, _, _| {
                    let other = coded(
                        77,
                        &Context {
                            round: r4,
                            leader: l.clone(),
                            parent: (View::zero(), C::EMPTY),
                        },
                        config(),
                    );
                    (3, child(4, r4, l, (View::new(3), other)))
                }),
            ),
            (
                "round",
                Box::new(move |l, _, a3| (3, child(4, round(0, 5), l, (View::new(3), a3)))),
            ),
            (
                "epoch",
                Box::new(move |l, _, a3| (3, child(4, round(1, 4), l, (View::new(3), a3)))),
            ),
            (
                "leader",
                Box::new(move |_, f, a3| (3, child(4, r4, f, (View::new(3), a3)))),
            ),
            (
                "coding config",
                Box::new(move |l, _, a3| {
                    let context = Context {
                        round: r4,
                        leader: l.clone(),
                        parent: (View::new(3), a3),
                    };
                    (3, coded(4, &context, coding_config_for_participants(7)))
                }),
            ),
            ("re-proposal", Box::new(move |_, _, a3| (3, a3))),
            (
                "skipped parent view",
                Box::new(move |l, _, a3| (2, child(4, r4, l, (View::new(2), a3)))),
            ),
        ];
        for (name, build) in cases {
            let h = Harness::new();
            let (leader, scheme, a3) = anchor_at(&h, 0, 3);
            let follower = participants()
                .iter()
                .find(|key| **key != leader)
                .unwrap()
                .clone();
            let (parent, payload) = build(&leader, &follower, a3);
            h.report(vote(scheme, r4, parent, payload));
            let expected = if name == "control" {
                vec![(r4, payload)]
            } else {
                vec![]
            };
            assert_eq!(h.gathered(), expected, "{name}");
        }
    }

    #[test]
    fn window_follows_only_the_anchor() {
        let h = Harness::new();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let mut parent = a3;
        let mut chain = Vec::new();
        for view in 4..=3 + AHEAD + 1 {
            let at = round(0, view);
            let payload = child(view, at, &leader, (View::new(view - 1), parent));
            chain.push((at, payload));
            h.report(vote(scheme, at, view - 1, payload));
            parent = payload;
        }

        // Gathered rounds never extend the window, so view 3 + AHEAD + 1 is dropped.
        let last = chain.pop().unwrap();
        assert_eq!(h.gathered(), chain);
        assert!(h.prefetch.inner.state.lock().pending.is_empty());

        // The voter verifies view 4, so the same vote now fits and extends the chain.
        h.prefetch.anchor(round(0, 4), leader, chain[0].1);
        h.report(vote(scheme, last.0, last.0.view().get() - 1, last.1));
        chain.push(last);
        assert_eq!(h.gathered(), chain);
    }

    #[test]
    fn equivocation_gathers_one_commitment_per_round() {
        let h = Harness::new();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let r4 = round(0, 4);
        let c4 = child(4, r4, &leader, (View::new(3), a3));
        let fork = child(40, r4, &leader, (View::new(3), a3));
        let r5 = round(0, 5);

        h.report(vote(scheme, r4, 3, c4));
        h.report(vote(scheme, r4, 3, fork));
        h.report(vote(scheme, r4, 3, c4));
        h.report(vote(
            scheme,
            r5,
            4,
            child(50, r5, &leader, (View::new(4), fork)),
        ));
        assert_eq!(h.gathered(), vec![(r4, c4)]);
    }

    #[test]
    fn out_of_order_child_waits_for_its_parent() {
        let h = Harness::new();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let (r4, r5, r6) = (round(0, 4), round(0, 5), round(0, 6));
        let c4 = child(4, r4, &leader, (View::new(3), a3));
        let c5 = child(5, r5, &leader, (View::new(4), c4));
        let c6 = child(6, r6, &leader, (View::new(5), c5));

        h.report(vote(scheme, r6, 5, c6));
        h.report(vote(scheme, r5, 4, c5));
        assert!(h.gathered().is_empty());
        assert_eq!(h.prefetch.inner.state.lock().pending.len(), 2);

        // One report runs at most VERIFY_BUDGET signature checks, lowest round first.
        let before = h.verifications.load(Ordering::Relaxed);
        h.report(vote(scheme, r4, 3, c4));
        assert_eq!(h.gathered(), vec![(r4, c4), (r5, c5)]);
        assert_eq!(
            h.verifications.load(Ordering::Relaxed) - before,
            VERIFY_BUDGET
        );

        // Any later activity drains the rest.
        h.report(vote(h.follower(r4), r4, 3, c4));
        assert_eq!(h.gathered(), vec![(r4, c4), (r5, c5), (r6, c6)]);
    }

    #[test]
    fn conflicting_anchor_cuts_the_chain() {
        let h = Harness::new();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let (r3, r4, r5) = (round(0, 3), round(0, 4), round(0, 5));
        let c4 = child(4, r4, &leader, (View::new(3), a3));
        h.report(vote(scheme, r4, 3, c4));
        assert_eq!(h.gathered(), vec![(r4, c4)]);

        // The voter verified a different payload at the same round.
        let other = anchored(33, r3, &leader);
        h.prefetch.anchor(r3, leader.clone(), other);
        h.report(vote(
            scheme,
            r5,
            4,
            child(5, r5, &leader, (View::new(4), c4)),
        ));
        h.report(vote(
            scheme,
            r4,
            3,
            child(44, r4, &leader, (View::new(3), other)),
        ));
        assert_eq!(h.gathered(), vec![(r4, c4)]);

        // Repeating the anchor that replaced it changes nothing.
        h.prefetch.anchor(r3, leader, other);
        assert!(matches!(
            h.prefetch.inner.state.lock().slots.get(&r4),
            Some(Slot::Closed)
        ));
    }

    #[test]
    fn stale_anchor_is_ignored_and_repeat_keeps_the_chain() {
        let h = Harness::new();
        let (leader, scheme, a5) = anchor_at(&h, 0, 5);
        let (r3, r4, r6, r7) = (round(0, 3), round(0, 4), round(0, 6), round(0, 7));

        // An older verification arriving late neither rewinds nor reopens rounds.
        let a3 = anchored(3, r3, &leader);
        h.prefetch.anchor(r3, leader.clone(), a3);
        h.report(vote(
            scheme,
            r4,
            3,
            child(4, r4, &leader, (View::new(3), a3)),
        ));
        assert!(h.gathered().is_empty());

        let c6 = child(6, r6, &leader, (View::new(5), a5));
        h.report(vote(scheme, r6, 5, c6));
        h.prefetch.anchor(round(0, 5), leader.clone(), a5);
        let c7 = child(7, r7, &leader, (View::new(6), c6));
        h.report(vote(scheme, r7, 6, c7));
        assert_eq!(h.gathered(), vec![(r6, c6), (r7, c7)]);
    }

    #[test]
    fn invalid_anchor_pauses_until_a_valid_one() {
        let h = Harness::new();
        let (r3, r4, r5, r6) = (round(0, 3), round(0, 4), round(0, 5), round(0, 6));
        let (leader, scheme) = h.leader(r3);
        let follower = participants()
            .iter()
            .find(|key| **key != leader)
            .unwrap()
            .clone();

        // Wrong leader for the round.
        let a3 = anchored(3, r3, &leader);
        h.prefetch.anchor(r3, follower, a3);
        h.report(vote(
            scheme,
            r4,
            3,
            child(4, r4, &leader, (View::new(3), a3)),
        ));
        assert!(h.gathered().is_empty());

        // Wrong coding configuration.
        let a4 = coded(
            4,
            &Context {
                round: r4,
                leader: leader.clone(),
                parent: (View::new(3), a3),
            },
            coding_config_for_participants(7),
        );
        h.prefetch.anchor(r4, leader.clone(), a4);
        h.report(vote(
            scheme,
            r5,
            4,
            child(5, r5, &leader, (View::new(4), a4)),
        ));
        assert!(h.gathered().is_empty());

        // A valid anchor resumes gathering.
        let a5 = anchored(5, r5, &leader);
        h.prefetch.anchor(r5, leader.clone(), a5);
        let c6 = child(6, r6, &leader, (View::new(5), a5));
        h.report(vote(scheme, r6, 5, c6));
        assert_eq!(h.gathered(), vec![(r6, c6)]);
    }

    #[test]
    fn epoch_rollover_needs_an_anchor_in_the_new_epoch() {
        let h = Harness::new();
        let (leader0, scheme0, a3) = anchor_at(&h, 0, 3);
        let (next3, next4) = (round(1, 3), round(1, 4));
        let (leader1, scheme1) = h.leader(next4);
        let a3_next = anchored(103, next3, &leader1);
        let c4_next = child(104, next4, &leader1, (View::new(3), a3_next));

        // The anchor is still in epoch 0.
        h.report(vote(scheme1, next4, 3, c4_next));
        assert!(h.gathered().is_empty());

        h.prefetch.anchor(next3, leader1, a3_next);
        h.report(vote(scheme1, next4, 3, c4_next));
        let r4 = round(0, 4);
        h.report(vote(
            scheme0,
            r4,
            3,
            child(4, r4, &leader0, (View::new(3), a3)),
        ));
        assert_eq!(h.gathered(), vec![(next4, c4_next)]);
    }

    #[test]
    fn next_term_is_never_gathered() {
        let h = Harness::new();
        let last = u64::from(TERM);
        let (leader, scheme, anchor) = anchor_at(&h, 0, last - 1);
        let end = round(0, last);
        let c_end = child(last, end, &leader, (View::new(last - 1), anchor));
        h.report(vote(scheme, end, last - 1, c_end));

        // The next term's leader is elected from the schedule but never anchored.
        let start = round(0, last + 1);
        let (next_leader, next_scheme) = h.leader(start);
        assert_ne!(next_leader, leader);
        let c_start = child(last + 1, start, &next_leader, (View::new(last), c_end));
        h.report(vote(next_scheme, start, last, c_start));
        let second = round(0, last + 2);
        let c_second = child(
            last + 2,
            second,
            &next_leader,
            (View::new(last + 1), c_start),
        );
        h.report(vote(next_scheme, second, last + 1, c_second));
        assert_eq!(h.gathered(), vec![(end, c_end)]);
    }

    #[test]
    fn signature_check_result_is_discarded_if_the_anchor_moves() {
        let h = Harness::new();
        let geometry = h.prefetch.inner.geometry.as_ref().unwrap();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let (r3, r4) = (round(0, 3), round(0, 4));
        let c4 = child(4, r4, &leader, (View::new(3), a3));
        let Activity::Notarize(notarize) = vote(scheme, r4, 3, c4) else {
            unreachable!()
        };

        // The voter verifies view 4 while the signature check runs.
        let mut state = h.prefetch.inner.state.lock();
        state.admit(geometry, notarize.clone());
        let (round, job) = state.next_job(geometry).unwrap();
        state.anchor(
            r4,
            Some(Root {
                round: r4,
                leader: leader.clone(),
                payload: c4,
            }),
        );
        assert!(!state.commit(round, job.parent, c4, &job.leader, true));

        // A conflicting anchor at the parent closes the reserved round instead.
        let mut state2 = State::<H, P, VoteTree> {
            floor: None,
            root: None,
            slots: BTreeMap::new(),
            pending: BTreeMap::new(),
        };
        state2.anchor(
            r3,
            Some(Root {
                round: r3,
                leader: leader.clone(),
                payload: a3,
            }),
        );
        state2.admit(geometry, notarize);
        let (round, job) = state2.next_job(geometry).unwrap();
        let other = anchored(33, r3, &leader);
        state2.anchor(
            r3,
            Some(Root {
                round: r3,
                leader,
                payload: other,
            }),
        );
        assert!(!state2.commit(round, job.parent, c4, &job.leader, true));
        assert!(matches!(state2.slots.get(&r4), Some(Slot::Closed)));
    }

    #[test]
    fn memory_is_bounded_by_the_window() {
        let h = Harness::new();
        let (leader, scheme, _) = anchor_at(&h, 0, 3);
        // Votes whose parents never arrive stay pending only inside the window.
        for view in 5..=40 {
            let at = round(0, view);
            let orphan = child(view, at, &leader, (View::new(view - 1), C::EMPTY));
            h.report(vote(scheme, at, view - 1, orphan));
        }
        let state = h.prefetch.inner.state.lock();
        assert!(state.pending.len() as u64 <= AHEAD);
        assert!(state.slots.len() as u64 <= AHEAD);
        assert!(h.gathered().is_empty());
    }

    #[test]
    fn old_epoch_votes_after_rollover_start_no_work() {
        let h = Harness::new();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let r4 = round(0, 4);
        let old = vote(scheme, r4, 3, child(4, r4, &leader, (View::new(3), a3)));

        // The next epoch's voter verifies a proposal before the old vote is reported.
        anchor_at(&h, 1, 3);
        let before = h.verifications.load(Ordering::Relaxed);
        h.report(old);
        assert!(h.gathered().is_empty());
        assert_eq!(h.verifications.load(Ordering::Relaxed), before);
        let state = h.prefetch.inner.state.lock();
        assert!(state.pending.is_empty());
        assert!(state.slots.is_empty());
    }

    #[test]
    fn late_old_epoch_anchor_cannot_reopen_the_old_epoch() {
        let h = Harness::new();
        let (leader1, scheme1, b3) = anchor_at(&h, 1, 3);

        // A verification from the finished epoch, at a higher view, arrives late.
        let (leader0, scheme0, a8) = anchor_at(&h, 0, 8);
        let r9 = round(0, 9);
        let before = h.verifications.load(Ordering::Relaxed);
        h.report(vote(
            scheme0,
            r9,
            8,
            child(9, r9, &leader0, (View::new(8), a8)),
        ));
        assert!(h.gathered().is_empty());
        assert_eq!(h.verifications.load(Ordering::Relaxed), before);
        assert_eq!(h.prefetch.inner.state.lock().floor, Some(round(1, 3)));

        // The new epoch still gathers from its own anchor.
        let next = round(1, 4);
        let c = child(104, next, &leader1, (View::new(3), b3));
        h.report(vote(scheme1, next, 3, c));
        assert_eq!(h.gathered(), vec![(next, c)]);
    }

    #[test]
    fn in_flight_check_from_the_old_epoch_is_discarded() {
        let h = Harness::new();
        let geometry = h.prefetch.inner.geometry.as_ref().unwrap();
        let (leader, scheme, a3) = anchor_at(&h, 0, 3);
        let r4 = round(0, 4);
        let c4 = child(4, r4, &leader, (View::new(3), a3));
        let Activity::Notarize(notarize) = vote(scheme, r4, 3, c4) else {
            unreachable!()
        };
        let next = round(1, 3);
        let (next_leader, _) = h.leader(next);
        let payload = anchored(103, next, &next_leader);

        let mut state = h.prefetch.inner.state.lock();
        state.admit(geometry, notarize);
        let (reserved, job) = state.next_job(geometry).unwrap();
        state.anchor(
            next,
            Some(Root {
                round: next,
                leader: next_leader,
                payload,
            }),
        );
        assert!(!state.commit(reserved, job.parent, c4, &job.leader, true));
        assert!(state.slots.is_empty());
        assert!(state.pending.is_empty());
    }

    #[test]
    fn rounds_at_or_below_the_anchor_start_no_work() {
        let h = Harness::new();
        let (leader, scheme, a5) = anchor_at(&h, 0, 5);
        let before = h.verifications.load(Ordering::Relaxed);
        for view in [4, 5] {
            let at = round(0, view);
            let payload = child(view, at, &leader, (View::new(view - 1), a5));
            h.report(vote(scheme, at, view - 1, payload));
        }
        assert!(h.gathered().is_empty());
        assert_eq!(h.verifications.load(Ordering::Relaxed), before);
        let state = h.prefetch.inner.state.lock();
        assert!(state.pending.is_empty());
        assert!(state.slots.is_empty());
    }

    #[test]
    fn geometry_rejects_rotation_and_small_committees() {
        let participants = participants();
        let rotating = geometry::<P, VoteTree>(4, &participants, Terms::rotating());
        assert!(rotating.is_none());
        assert!(geometry::<P, VoteTree>(3, &participants, terms()).is_none());

        let stable = geometry::<P, VoteTree>(4, &participants, terms()).unwrap();
        assert_eq!(stable.ahead, AHEAD);
        assert_eq!(stable.coding, coding_config_for_participants(4));
        let wide = Terms::stable(
            TermLength::new(NZU32!(TERM)),
            NZDuration!(Duration::from_secs(1)),
            ViewDelta::new(u64::MAX),
        );
        let capped = geometry::<P, VoteTree>(4, &participants, wide).unwrap();
        assert_eq!(capped.ahead, MAX_AHEAD);
    }

    #[test]
    fn disabled_hook_is_inert() {
        let h = Harness::with(None);
        let enabled = Harness::new();
        let (leader, scheme, a3) = anchor_at(&enabled, 0, 3);
        let r4 = round(0, 4);
        let c4 = child(4, r4, &leader, (View::new(3), a3));
        h.prefetch.anchor(round(0, 3), leader, a3);
        h.report(vote(scheme, r4, 3, c4));
        assert!(h.gathered().is_empty());
        assert_eq!(h.verifications.load(Ordering::Relaxed), 0);
    }
}
