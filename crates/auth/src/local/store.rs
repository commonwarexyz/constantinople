//! Durable first decisions for one fixed network and generation.
//!
//! Give each role and validator its own network-scoped partition and a single
//! writer. Neither log can be pruned while any of its messages remain eligible.

use super::CAP;
use crate::{PublicKey, VerdictsConfig};
use bytes::BufMut;
use commonware_codec::{
    Buf, CodecFixedShared, Error as CodecError, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::Digest;
use commonware_parallel::Strategy;
use commonware_runtime::ReadOptions;
use commonware_storage::{
    Context,
    journal::{
        Error,
        contiguous::{Contiguous, Many, fixed::Journal},
    },
};
use futures::{StreamExt as _, pin_mut};
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    num::NonZeroUsize,
};

/// A channel-authenticated submission to its designated proposer.
pub struct Check {
    /// Account whose generation a fresh rejection closes.
    pub user: PublicKey,
    /// Transaction digest, binding the account and proposer.
    pub digest: [u8; 32],
    /// Full ingress MAC over the authenticated envelope.
    pub commitment: [u8; 32],
    /// Aggregate screen result, used only for a fresh, active submission.
    pub passes: bool,
}

/// One journal preserves the order of pins and retirements across a crash.
enum Decision {
    Accepted {
        digest: [u8; 32],
        commitment: [u8; 32],
    },
    Retired(PublicKey),
}

impl FixedSize for Decision {
    const SIZE: usize = bool::SIZE + 32 + 32;
}

impl Write for Decision {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Accepted { digest, commitment } => {
                true.write(buf);
                digest.write(buf);
                commitment.write(buf);
            }
            Self::Retired(user) => {
                false.write(buf);
                user.write(buf);
                buf.put_bytes(0, 32);
            }
        }
    }
}

impl Read for Decision {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let accepted = bool::read(buf)?;
        let key = <[u8; 32]>::read(buf)?;
        let commitment = <[u8; 32]>::read(buf)?;
        if accepted {
            Ok(Self::Accepted {
                digest: key,
                commitment,
            })
        } else if commitment == [0; 32] {
            Ok(Self::Retired(key.into()))
        } else {
            Err(CodecError::Invalid(
                "Decision",
                "nonzero retirement padding",
            ))
        }
    }
}

// Bound the size of each individual table growth by splitting on the first
// digest byte. Admission still processes every account in strict input order.
const SHARDS: usize = 256;

fn index<K, V>(records: u64) -> Result<Vec<HashMap<K, V>>, Error> {
    let size = usize::try_from(records).map_err(|_| Error::SizeOverflow)?;
    Ok((0..SHARDS)
        .map(|_| HashMap::with_capacity(size.div_ceil(SHARDS)))
        .collect())
}

/// Pins each accepted envelope and retires an account on its first fresh rejection.
pub struct AdmissionLog<E: Context> {
    journal: Option<Journal<E, Decision>>,
    accepted: Vec<HashMap<[u8; 32], blake3::Hash>>,
    retired: HashSet<PublicKey>,
}

impl<E: Context> AdmissionLog<E> {
    /// Recover all pins and retirements before serving submissions.
    pub async fn init(context: E, config: VerdictsConfig) -> Result<Self, Error> {
        let buffer = config.replay_buffer;
        let journal = Journal::init(context, config).await?;
        let mut accepted = index(journal.size())?;
        let mut retired = HashSet::new();
        replay(&journal, buffer, |decision| match decision {
            Decision::Accepted { digest, commitment } => accepted[usize::from(digest[0])]
                .insert(digest, blake3::Hash::from_bytes(commitment))
                .is_none(),
            Decision::Retired(user) => retired.insert(user),
        })
        .await?;
        Ok(Self {
            journal: Some(journal),
            accepted,
            retired,
        })
    }

    /// Grant only if every check is admitted. Even on denial, persist every
    /// individual decision in input order before returning the aggregate.
    /// A worker may have computed a speculative result for a replay, conflict
    /// or retired account. Only the first fresh result is ever consumed.
    ///
    /// # Panics
    ///
    /// Panics if a previous write failed or was cancelled. Reopen before retrying.
    pub async fn commit(&mut self, checks: Vec<Check>) -> Result<bool, Error> {
        Ok(self.commit_many(vec![checks]).await?[0])
    }

    /// Apply queued batches in receive order, sharing one durability barrier.
    /// Each result covers only its own batch. A rejected batch can still pin
    /// accepted rows or retire an account seen again by a later batch.
    ///
    /// # Panics
    ///
    /// Panics if a previous write failed or was cancelled. Reopen before retrying.
    pub async fn commit_many(&mut self, batches: Vec<Vec<Check>>) -> Result<Vec<bool>, Error> {
        let journal = self.journal.take().expect("admission log must be reopened");
        let mut decisions = Vec::with_capacity(batches.iter().map(Vec::len).sum());
        let mut grants = Vec::with_capacity(batches.len());
        for checks in batches {
            grants.push(self.decide(checks, &mut decisions));
        }
        self.journal = Some(persist(journal, &decisions).await?);
        Ok(grants)
    }

    fn decide(&mut self, checks: Vec<Check>, decisions: &mut Vec<Decision>) -> bool {
        let mut grant = true;
        for check in checks {
            let commitment = blake3::Hash::from_bytes(check.commitment);
            match self.accepted[usize::from(check.digest[0])].entry(check.digest) {
                // Exact retries survive retirement. Conflicts never retire the user.
                Entry::Occupied(pin) => grant &= *pin.get() == commitment,
                Entry::Vacant(_) if self.retired.contains(&check.user) => grant = false,
                Entry::Vacant(pin) if check.passes => {
                    pin.insert(commitment);
                    decisions.push(Decision::Accepted {
                        digest: check.digest,
                        commitment: check.commitment,
                    });
                }
                Entry::Vacant(_) => {
                    self.retired.insert(check.user);
                    decisions.push(Decision::Retired(check.user));
                    grant = false;
                }
            }
        }
        grant
    }
}

struct Score<D>(D, u8);

impl<D: Digest> FixedSize for Score<D> {
    const SIZE: usize = D::SIZE + u8::SIZE;
}

impl<D: Digest> Write for Score<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
        self.1.write(buf);
    }
}

impl<D: Digest> Read for Score<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let digest = D::read(buf)?;
        let score = u8::read(buf)?;
        if score > CAP {
            return Err(CodecError::Invalid("Score", "score exceeds cap"));
        }
        Ok(Self(digest, score))
    }
}

/// The first score for every eligible transaction, including full scores.
/// The digest binds the designated proposer. The index grows with the number
/// of distinct digests and retains no tags or block data.
pub struct Scores<E: Context, D: Digest> {
    journal: Option<Journal<E, Score<D>>>,
    scores: Vec<HashMap<D, u8>>,
}

impl<E: Context, D: Digest> Scores<E, D> {
    /// Recover this validator's first scores across all views and forks.
    pub async fn init(context: E, config: VerdictsConfig) -> Result<Self, Error> {
        let buffer = config.replay_buffer;
        let journal = Journal::init(context, config).await?;
        let mut scores = index(journal.size())?;
        replay(&journal, buffer, |Score(digest, score): Score<D>| {
            scores[usize::from(digest[0])]
                .insert(digest, score)
                .is_none()
        })
        .await?;
        Ok(Self {
            journal: Some(journal),
            scores,
        })
    }

    /// Number of distinct transaction digests with a durable first score.
    ///
    /// # Panics
    ///
    /// Panics if a prior write was cancelled or failed. Reopen before reading.
    pub fn size(&self) -> u64 {
        self.journal
            .as_ref()
            .expect("score log must be reopened")
            .size()
    }

    /// Evaluate each unseen digest once, on its first input, and return
    /// durable scores in the original order. Only authenticated requests
    /// from the transaction's designated proposer may reach this store.
    ///
    /// # Panics
    ///
    /// Panics if a fresh score exceeds [`CAP`] or a previous write failed or
    /// was cancelled. Reopen before retrying.
    pub async fn resolve<T: Send>(
        &mut self,
        strategy: &impl Strategy,
        entries: impl IntoIterator<Item = (D, T)>,
        evaluate: impl Fn(T) -> u8 + Send + Sync,
    ) -> Result<Vec<u8>, Error> {
        let journal = self.journal.take().expect("score log must be reopened");
        // Preserve order within each shard. All occurrences of a digest
        // share one entry even when a proposal repeats it with a new field.
        let mut jobs: Vec<Vec<_>> = (0..SHARDS).map(|_| Vec::new()).collect();
        let mut result = Vec::new();
        for (digest, input) in entries {
            jobs[usize::from(digest[0])].push((result.len(), digest, input));
            result.push(0);
        }
        let shards = self
            .scores
            .iter_mut()
            .zip(jobs)
            .filter(|(_, jobs)| !jobs.is_empty());
        let per_shard = result.len().div_ceil(SHARDS);
        let batches =
            strategy.map_collect_vec_with_multiplier(shards, per_shard, |(scores, jobs)| {
                let mut fresh = Vec::with_capacity(jobs.len());
                let mut replies = Vec::with_capacity(jobs.len());
                for (index, digest, input) in jobs {
                    let score = *scores.entry(digest).or_insert_with(|| {
                        let score = evaluate(input);
                        assert!(score <= CAP, "score exceeds cap");
                        fresh.push(Score(digest, score));
                        score
                    });
                    replies.push((index, score));
                }
                (fresh, replies)
            });

        // Different digests commute. Sync the entire proposal before any
        // score can be returned, including cached scores in the same batch.
        let mut updates = Vec::with_capacity(result.len());
        for (batch, replies) in batches {
            updates.extend(batch);
            for (index, score) in replies {
                result[index] = score;
            }
        }
        self.journal = Some(persist(journal, &updates).await?);
        Ok(result)
    }
}

async fn replay<E: Context, T: CodecFixedShared>(
    journal: &Journal<E, T>,
    buffer: NonZeroUsize,
    mut insert: impl FnMut(T) -> bool,
) -> Result<(), Error> {
    // Always start at zero so a pruned prefix fails closed.
    let batches = journal
        .replay(0..journal.size(), buffer, ReadOptions::default())
        .await?;
    pin_mut!(batches);
    while let Some(batch) = batches.next().await {
        for item in batch?.items {
            if !insert(item) {
                return Err(Error::Corruption("duplicate local MAC decision".into()));
            }
        }
    }
    Ok(())
}

// The caller takes the journal before changing its index. Only a successful
// write restores it, so a cancelled sync cannot expose even a cached result.
async fn persist<E: Context, T: CodecFixedShared>(
    journal: Journal<E, T>,
    items: &[T],
) -> Result<Journal<E, T>, Error> {
    if items.is_empty() {
        return Ok(journal);
    }
    let (journal, _) = journal.append_many(Many::Flat(items)).await?;
    journal.sync().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
    use commonware_runtime::{
        Runner as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic,
        mocks::{DelayedSyncContext, PendingSyncs},
    };
    use commonware_utils::{NZU16, NZU64, NZUsize};
    use futures::FutureExt as _;

    fn config() -> VerdictsConfig {
        VerdictsConfig {
            partition: "local".into(),
            items_per_blob: NZU64!(2),
            page_cache: CacheRef::new(NZU16!(128), NZUsize!(16)),
            write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(128),
        }
    }

    fn check(user: u8, digest: u8, commitment: u8, passes: bool) -> Check {
        Check {
            user: [user; 32].into(),
            digest: [digest; 32],
            commitment: [commitment; 32],
            passes,
        }
    }

    #[test]
    fn admission_replays_full_digest_pins_across_all_shards() {
        let mut cfg = config();
        cfg.items_per_blob = NZU64!(512);
        let ((), checkpoint) =
            deterministic::Runner::default().start_and_recover(|ctx| async move {
                let mut log = AdmissionLog::init(ctx.child("log"), cfg).await.unwrap();
                let mut checks: Vec<_> =
                    (0..=u8::MAX).rev().map(|i| check(1, i, i, true)).collect();
                let mut same_prefix = check(1, 0, 17, true);
                same_prefix.digest[31] = 11;
                checks.push(same_prefix);
                assert!(log.commit(checks).await.unwrap());
                assert!(!log.commit(vec![check(1, 0, 19, false)]).await.unwrap());
            });
        deterministic::Runner::from(checkpoint).start(|ctx| async move {
            let mut cfg = config();
            cfg.items_per_blob = NZU64!(512);
            let mut log = AdmissionLog::init(ctx.child("log"), cfg).await.unwrap();
            let mut retries: Vec<_> = (0..=u8::MAX).map(|i| check(1, i, i, false)).collect();
            let mut same_prefix = check(1, 0, 17, false);
            same_prefix.digest[31] = 11;
            retries.push(same_prefix);
            assert!(log.commit(retries).await.unwrap());
            assert_eq!(log.accepted[0].len(), 2);
            assert!(log.accepted[1..].iter().all(|table| table.len() == 1));
        });
    }

    #[test]
    fn mixed_denial_preserves_pins_and_retirements_across_restart() {
        let ((), checkpoint) =
            deterministic::Runner::default().start_and_recover(|ctx| async move {
                let mut log = AdmissionLog::init(ctx.child("log"), config())
                    .await
                    .unwrap();
                let checks = vec![
                    check(1, 1, 1, true),
                    check(1, 1, 2, false), // Conflict cannot retire account 1.
                    check(1, 2, 3, true),
                    check(1, 3, 4, false), // First fresh rejection retires account 1.
                    check(1, 3, 5, true),
                    check(1, 4, 6, true),
                    check(2, 5, 7, true), // Account 2 still gets a durable pin.
                ];
                assert!(!log.commit(checks).await.unwrap());
            });
        deterministic::Runner::from(checkpoint).start(|ctx| async move {
            let mut log = AdmissionLog::init(ctx.child("log"), config())
                .await
                .unwrap();
            let retries = vec![
                check(1, 1, 1, false),
                check(1, 2, 3, true),
                check(2, 5, 7, true),
            ];
            assert!(log.commit(retries).await.unwrap());
            for denied in [
                check(1, 1, 2, true),
                check(1, 3, 5, true),
                check(1, 4, 6, true),
                check(1, 6, 8, true),
                check(2, 5, 9, true),
            ] {
                assert!(!log.commit(vec![denied]).await.unwrap());
            }
            assert!(log.commit(vec![check(2, 7, 10, true)]).await.unwrap());
        });
    }

    #[test]
    fn grouped_admission_preserves_reply_boundaries_and_input_order_across_restart() {
        let ((), checkpoint) =
            deterministic::Runner::default().start_and_recover(|ctx| async move {
                let mut log = AdmissionLog::init(ctx.child("log"), config())
                    .await
                    .unwrap();
                let results = log
                    .commit_many(vec![
                        vec![check(1, 1, 1, true)],
                        vec![check(1, 1, 9, false), check(1, 2, 2, true)],
                        vec![check(1, 3, 3, false), check(2, 4, 4, true)],
                        vec![check(1, 5, 5, true)],
                        vec![check(1, 2, 2, false), check(2, 4, 4, false)],
                    ])
                    .await
                    .unwrap();
                assert_eq!(results, [true, false, false, false, true]);
            });
        deterministic::Runner::from(checkpoint).start(|ctx| async move {
            let mut log = AdmissionLog::init(ctx.child("log"), config())
                .await
                .unwrap();
            assert_eq!(
                log.commit_many(vec![
                    vec![check(1, 1, 1, false), check(1, 2, 2, false)],
                    vec![check(1, 6, 6, true)],
                    vec![check(2, 4, 4, false), check(2, 7, 7, true)],
                ])
                .await
                .unwrap(),
                [true, false, true]
            );
        });
    }

    #[test]
    fn first_scores_survive_duplicates_and_restart() {
        let a = Sha256Digest::from([1; 32]);
        let b = Sha256Digest::from([2; 32]);
        let mut same_shard = [3; 32];
        same_shard[0] = 1;
        let c = Sha256Digest::from(same_shard);
        let ((), checkpoint) =
            deterministic::Runner::default().start_and_recover(|ctx| async move {
                let mut log = Scores::init(ctx.child("log"), config()).await.unwrap();
                let workers = Rayon::new(ThreadPoolBuilder::new(NZUsize!(3))).unwrap();
                // These repeated fields must never reach the evaluator.
                let entries = [(a, CAP), (b, 0), (a, 255), (c, 7), (b, 255)];
                assert_eq!(
                    log.resolve(&workers, entries, |s| s).await.unwrap(),
                    [CAP, 0, CAP, 7, 0]
                );
                assert_eq!(
                    log.resolve(&workers, [(c, ())], |()| unreachable!())
                        .await
                        .unwrap(),
                    [7]
                );
            });
        deterministic::Runner::from(checkpoint).start(|ctx| async move {
            let mut log = Scores::init(ctx.child("log"), config()).await.unwrap();
            let entries = [(b, CAP), (a, 0), (c, 0), (a, 3)];
            assert_eq!(
                log.resolve(&Sequential, entries, |_| unreachable!())
                    .await
                    .unwrap(),
                [0, CAP, 7, CAP]
            );
        });
    }

    #[test]
    fn parallel_scores_keep_transaction_order_across_shards() {
        deterministic::Runner::default().start(|ctx| async move {
            let mut cfg = config();
            cfg.items_per_blob = NZU64!(4096);
            let mut log = Scores::init(ctx.child("log"), cfg).await.unwrap();
            let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
            let unique: Vec<_> = (0..4096u32)
                .map(|i| {
                    let mut key = [0; 32];
                    key[..4].copy_from_slice(&i.to_le_bytes());
                    (Sha256Digest::from(key), i as u8 % (CAP + 1))
                })
                .collect();
            let repeats = unique.iter().rev().map(|&(d, _)| (d, u8::MAX));
            let entries = unique.iter().copied().chain(repeats);
            let expected: Vec<_> = unique
                .iter()
                .chain(unique.iter().rev())
                .map(|&(_, s)| s)
                .collect();
            assert_eq!(log.resolve(&pool, entries, |v| v).await.unwrap(), expected);
        });
    }

    #[test]
    #[should_panic(expected = "admission log must be reopened")]
    fn cancelled_sync_cannot_grant_a_cached_retry() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            pending.unblock();
            let delayed = DelayedSyncContext {
                inner: ctx.child("log"),
                pending: pending.clone(),
            };
            let mut log = AdmissionLog::init(delayed, config()).await.unwrap();
            pending.arm();
            let submit = || vec![check(1, 1, 1, true)];
            assert!(log.commit(submit()).now_or_never().is_none());
            assert_eq!(pending.calls(), 1);
            log.commit(submit()).await.unwrap();
        });
    }

    #[test]
    #[should_panic(expected = "score log must be reopened")]
    fn failed_sync_cannot_release_a_cached_score() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            pending.unblock();
            let delayed = DelayedSyncContext {
                inner: ctx.child("log"),
                pending: pending.clone(),
            };
            let mut log = Scores::init(delayed, config()).await.unwrap();
            let perfect = Sha256Digest::from([2; 32]);
            assert_eq!(
                log.resolve(&Sequential, [(perfect, CAP)], |s| s)
                    .await
                    .unwrap(),
                [CAP]
            );
            pending.arm_fail();
            assert_eq!(
                log.resolve(&Sequential, [(perfect, 0)], |s| s)
                    .await
                    .unwrap(),
                [CAP]
            );
            let digest = Sha256Digest::from([1; 32]);
            assert!(
                log.resolve(&Sequential, [(digest, CAP)], |s| s)
                    .await
                    .is_err()
            );
            log.resolve(&Sequential, [(perfect, 0)], |s| s)
                .await
                .unwrap();
        });
    }
}
