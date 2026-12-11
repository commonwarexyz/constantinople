//! [`AccountReader`] adapters for the validator's state database.
//!
//! HTTP handlers run on the runtime that owns the database's storage, so they
//! read through [`StateDbReader`] directly, bounded by
//! [`BoundedAccountReader`].

use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Metrics, Spawner, Storage};
use constantinople_engine::types::StateSyncDb;
use constantinople_mempool::webserver::{AccountReader, AccountsUnavailable};
use constantinople_primitives::{Account, AccountKey, TransactionPublicKey};
use futures::future::{BoxFuture, FutureExt};

/// Forwards [`AccountReader::get`] to the attached state database.
pub struct StateDbReader<E, H, T>
where
    E: Storage + Clock + Metrics + Spawner + Send + Sync + 'static,
    H: Hasher,
    T: Strategy,
{
    db: StateSyncDb<E, H, T>,
}

impl<E, H, T> StateDbReader<E, H, T>
where
    E: Storage + Clock + Metrics + Spawner + Send + Sync + 'static,
    H: Hasher,
    T: Strategy,
{
    pub const fn new(db: StateSyncDb<E, H, T>) -> Self {
        Self { db }
    }
}

impl<E, H, T> AccountReader for StateDbReader<E, H, T>
where
    E: Storage + Clock + Metrics + Spawner + Send + Sync + 'static,
    H: Hasher,
    T: Strategy,
{
    fn get<'a>(
        &'a self,
        public_key: TransactionPublicKey,
    ) -> BoxFuture<'a, Result<Option<Account>, AccountsUnavailable>> {
        async move {
            let db = self.db.read().await;
            db.get(&AccountKey::from_public_key(&public_key))
                .await
                .map_err(|_| AccountsUnavailable)
        }
        .boxed()
    }
}

pub use bounded::BoundedAccountReader;

mod bounded {
    use constantinople_mempool::webserver::{AccountReader, AccountsUnavailable};
    use constantinople_primitives::{Account, TransactionPublicKey};
    use futures::future::{BoxFuture, FutureExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Semaphore;

    /// Lookups that [`BoundedAccountReader`] runs at once.
    pub(super) const MAX_ACTIVE_LOOKUPS: usize = 32;

    /// Lookups that wait for a free slot in [`BoundedAccountReader`]. Lookups
    /// beyond these are unavailable.
    pub(super) const MAX_QUEUED_LOOKUPS: usize = 256;

    /// [`AccountReader`] that bounds the lookups made through it.
    ///
    /// At most [`MAX_ACTIVE_LOOKUPS`] lookups read at once and at most
    /// [`MAX_QUEUED_LOOKUPS`] more wait for a slot. Further lookups are
    /// unavailable rather than queued, so overload answers `503` instead of
    /// growing without bound. A lookup releases its slot when its future
    /// completes or is dropped.
    pub struct BoundedAccountReader<R: AccountReader> {
        inner: R,
        active: Semaphore,
        outstanding: AtomicUsize,
        max_outstanding: usize,
    }

    impl<R: AccountReader> BoundedAccountReader<R> {
        /// Bounds lookups through `inner` by the default limits.
        pub fn new(inner: R) -> Self {
            Self::with_limits(inner, MAX_ACTIVE_LOOKUPS, MAX_QUEUED_LOOKUPS)
        }

        /// Bounds lookups through `inner` to `active` at once, with `queued`
        /// more waiting.
        pub(crate) fn with_limits(inner: R, active: usize, queued: usize) -> Self {
            assert!(active > 0, "at least one lookup must be able to run");
            Self {
                inner,
                active: Semaphore::new(active),
                outstanding: AtomicUsize::new(0),
                max_outstanding: active.checked_add(queued).expect("lookup bound overflowed"),
            }
        }

        /// Returns the lookups reading or waiting for a slot.
        #[cfg(test)]
        pub(super) fn outstanding(&self) -> usize {
            self.outstanding.load(Ordering::Acquire)
        }

        /// Reserves a slot for one lookup, if any is free.
        fn reserve(&self) -> Option<Slot<'_>> {
            let mut outstanding = self.outstanding.load(Ordering::Acquire);
            loop {
                if outstanding >= self.max_outstanding {
                    return None;
                }
                match self.outstanding.compare_exchange_weak(
                    outstanding,
                    outstanding + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some(Slot(&self.outstanding)),
                    Err(current) => outstanding = current,
                }
            }
        }
    }

    /// A reserved lookup slot, released on drop.
    struct Slot<'a>(&'a AtomicUsize);

    impl Drop for Slot<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    impl<R: AccountReader> AccountReader for BoundedAccountReader<R> {
        fn get<'a>(
            &'a self,
            public_key: TransactionPublicKey,
        ) -> BoxFuture<'a, Result<Option<Account>, AccountsUnavailable>> {
            async move {
                let Some(_slot) = self.reserve() else {
                    return Err(AccountsUnavailable);
                };
                let _active = self
                    .active
                    .acquire()
                    .await
                    .map_err(|_| AccountsUnavailable)?;
                self.inner.get(public_key).await
            }
            .boxed()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::bounded::{BoundedAccountReader, MAX_ACTIVE_LOOKUPS, MAX_QUEUED_LOOKUPS};
    use commonware_cryptography::Signer as _;
    use commonware_cryptography_curve25519::signing::SigningKey;
    use commonware_runtime::{
        Clock as _, Handle, Runner as _, Spawner as _, Supervisor as _, deterministic,
    };
    use constantinople_mempool::webserver::{AccountReader, AccountsUnavailable};
    use constantinople_primitives::{Account, TransactionPublicKey};
    use futures::future::{BoxFuture, FutureExt as _};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::sync::Semaphore;

    fn public_key() -> TransactionPublicKey {
        TransactionPublicKey::ed25519(SigningKey::from_seed(0).public_key())
    }

    /// Counts the lookups reading through a [`GatedReader`].
    struct Gate {
        release: Semaphore,
        reading: AtomicUsize,
        most_reading: AtomicUsize,
    }

    impl Gate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                release: Semaphore::new(0),
                reading: AtomicUsize::new(0),
                most_reading: AtomicUsize::new(0),
            })
        }
    }

    /// Releases a reading count when its lookup ends or is dropped.
    struct Reading<'a>(&'a AtomicUsize);

    impl Drop for Reading<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Reader whose lookups find no account once the test releases them.
    struct GatedReader(Arc<Gate>);

    impl AccountReader for GatedReader {
        fn get<'a>(
            &'a self,
            _: TransactionPublicKey,
        ) -> BoxFuture<'a, Result<Option<Account>, AccountsUnavailable>> {
            async move {
                let reading = self.0.reading.fetch_add(1, Ordering::SeqCst) + 1;
                let _reading = Reading(&self.0.reading);
                self.0.most_reading.fetch_max(reading, Ordering::SeqCst);
                self.0
                    .release
                    .acquire()
                    .await
                    .expect("gate never closes")
                    .forget();
                Ok(None)
            }
            .boxed()
        }
    }

    type Bounded = Arc<BoundedAccountReader<GatedReader>>;

    fn bounded(active: usize, queued: usize) -> (Bounded, Arc<Gate>) {
        let gate = Gate::new();
        let reader = BoundedAccountReader::with_limits(GatedReader(gate.clone()), active, queued);
        (Arc::new(reader), gate)
    }

    fn spawn_lookup(
        context: &deterministic::Context,
        reader: &Bounded,
    ) -> Handle<Result<Option<Account>, AccountsUnavailable>> {
        let reader = reader.clone();
        context
            .child("lookup")
            .spawn(move |_| async move { reader.get(public_key()).await })
    }

    /// Lets other tasks run until `done` holds.
    async fn wait_for(context: &deterministic::Context, done: impl Fn() -> bool) {
        for _ in 0..1_000 {
            if done() {
                return;
            }
            context.sleep(Duration::from_millis(1)).await;
        }
        panic!("condition did not hold");
    }

    #[test]
    fn bounded_reads_queue_then_reject_lookups() {
        deterministic::Runner::default().start(|context| async move {
            let (reader, gate) = bounded(2, 3);
            let lookups: Vec<_> = (0..5).map(|_| spawn_lookup(&context, &reader)).collect();
            wait_for(&context, || reader.outstanding() == 5).await;

            // Two lookups read, three wait, and the next one is unavailable.
            assert_eq!(gate.reading.load(Ordering::SeqCst), 2);
            assert_eq!(reader.get(public_key()).await, Err(AccountsUnavailable));

            // Released lookups finish without exceeding the active bound.
            gate.release.add_permits(5);
            for lookup in lookups {
                assert_eq!(lookup.await.expect("lookup task"), Ok(None));
            }
            assert_eq!(gate.most_reading.load(Ordering::SeqCst), 2);
            assert_eq!(reader.outstanding(), 0);

            // Finished lookups free their slots.
            gate.release.add_permits(1);
            assert_eq!(reader.get(public_key()).await, Ok(None));
        });
    }

    #[test]
    fn dropped_bounded_lookups_release_their_slots() {
        deterministic::Runner::default().start(|context| async move {
            let (reader, gate) = bounded(1, 1);
            let active = spawn_lookup(&context, &reader);
            wait_for(&context, || gate.reading.load(Ordering::SeqCst) == 1).await;
            let queued = spawn_lookup(&context, &reader);
            wait_for(&context, || reader.outstanding() == 2).await;
            assert_eq!(reader.get(public_key()).await, Err(AccountsUnavailable));

            // A dropped waiting lookup frees its queue slot.
            queued.abort();
            wait_for(&context, || reader.outstanding() == 1).await;
            let next = spawn_lookup(&context, &reader);
            wait_for(&context, || reader.outstanding() == 2).await;
            assert_eq!(gate.reading.load(Ordering::SeqCst), 1);
            assert_eq!(reader.get(public_key()).await, Err(AccountsUnavailable));

            // A dropped reading lookup lets the waiting one read.
            active.abort();
            wait_for(&context, || reader.outstanding() == 1).await;
            wait_for(&context, || gate.reading.load(Ordering::SeqCst) == 1).await;
            gate.release.add_permits(1);
            assert_eq!(next.await.expect("lookup task"), Ok(None));
            assert_eq!(gate.reading.load(Ordering::SeqCst), 0);
            assert_eq!(reader.outstanding(), 0);
        });
    }

    #[test]
    fn default_bounds_are_32_active_and_256_queued() {
        deterministic::Runner::default().start(|context| async move {
            let gate = Gate::new();
            let reader: Bounded = Arc::new(BoundedAccountReader::new(GatedReader(gate.clone())));
            let outstanding = MAX_ACTIVE_LOOKUPS + MAX_QUEUED_LOOKUPS;
            assert_eq!(outstanding, 32 + 256);
            let lookups: Vec<_> = (0..outstanding)
                .map(|_| spawn_lookup(&context, &reader))
                .collect();
            wait_for(&context, || reader.outstanding() == outstanding).await;

            assert_eq!(gate.reading.load(Ordering::SeqCst), 32);
            assert_eq!(reader.get(public_key()).await, Err(AccountsUnavailable));

            gate.release.add_permits(outstanding);
            for lookup in lookups {
                assert_eq!(lookup.await.expect("lookup task"), Ok(None));
            }
            assert_eq!(gate.most_reading.load(Ordering::SeqCst), 32);
        });
    }
}
