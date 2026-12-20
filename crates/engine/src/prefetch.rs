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
use rand::{SeedableRng, TryRng as _, rngs::StdRng};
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
    pub(crate) fn new(
        provider: Schedule<P, V>,
        shards: ShardsMailbox<H, P>,
        terms: Terms,
        observe: Arc<Observe<H, P>>,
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
        )
    }

    fn from_parts(
        geometry: Option<Geometry<P, V>>,
        verifier: Box<Verifier<P, V>>,
        gather: Box<Gather<H, P>>,
        observe: Arc<Observe<H, P>>,
    ) -> Self {
        // WOTS+C verification ignores its generator. Seed one anyway, so a scheme that
        // randomizes verification never shares a fixed stream.
        let mut seed = [0u8; 32];
        let _ = rand::rngs::SysRng.try_fill_bytes(&mut seed);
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
