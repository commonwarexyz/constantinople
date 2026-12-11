//! [`AccountReader`] adapters for the validator's state database.
//!
//! HTTP handlers run on the sidecar tokio runtime, but io_uring storage
//! requests must start on a worker of the io_uring runtime.
//! [`BridgedAccountReader`] sends each lookup over a channel to
//! [`serve_account_reads`], which runs on the io_uring runtime and answers it
//! from [`StateDbReader`].

use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Metrics, Spawner, Storage, Supervisor};
use constantinople_engine::types::StateSyncDb;
use constantinople_mempool::webserver::{AccountReader, AccountsUnavailable};
use constantinople_primitives::{Account, AccountKey, TransactionPublicKey};
use futures::future::{BoxFuture, FutureExt};
use std::sync::Arc;
use tokio::sync::{Semaphore, mpsc, oneshot};

/// Lookups served concurrently on the io_uring runtime. Further requests wait
/// in the bridge channel, and requests that do not fit are unavailable.
const MAX_IN_FLIGHT_READS: usize = 32;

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

/// A lookup and the channel that receives its result.
pub type AccountRequest = (
    TransactionPublicKey,
    oneshot::Sender<Result<Option<Account>, AccountsUnavailable>>,
);

/// [`AccountReader`] answered by [`serve_account_reads`].
///
/// Lookups only await channels, so any runtime can make them.
pub struct BridgedAccountReader {
    requests: mpsc::Sender<AccountRequest>,
}

impl BridgedAccountReader {
    /// Returns a reader and the requests to pass to [`serve_account_reads`].
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<AccountRequest>) {
        let (requests, receiver) = mpsc::channel(capacity);
        (Self { requests }, receiver)
    }
}

impl AccountReader for BridgedAccountReader {
    fn get<'a>(
        &'a self,
        public_key: TransactionPublicKey,
    ) -> BoxFuture<'a, Result<Option<Account>, AccountsUnavailable>> {
        async move {
            // A full queue or a stopped server makes the state unavailable,
            // which is not the same as a missing account.
            let (response, result) = oneshot::channel();
            self.requests
                .try_send((public_key, response))
                .map_err(|_| AccountsUnavailable)?;
            result.await.map_err(|_| AccountsUnavailable)?
        }
        .boxed()
    }
}

/// Answer bridged lookups from `db` until every [`BridgedAccountReader`] is
/// dropped.
///
/// Must run on the runtime that owns the database's storage. Each lookup runs
/// in its own task, at most [`MAX_IN_FLIGHT_READS`] at a time.
pub async fn serve_account_reads<E, H, T>(
    context: E,
    db: StateSyncDb<E, H, T>,
    mut requests: mpsc::Receiver<AccountRequest>,
) where
    E: Storage + Clock + Metrics + Spawner + Supervisor + Send + Sync + 'static,
    H: Hasher,
    T: Strategy + Send + Sync + 'static,
{
    let reader = Arc::new(StateDbReader::new(db));
    let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_READS));
    while let Some((public_key, response)) = requests.recv().await {
        // A caller that stopped waiting needs no read.
        if response.is_closed() {
            continue;
        }
        let permit = permits
            .clone()
            .acquire_owned()
            .await
            .expect("account read permits are never closed");
        let reader = reader.clone();
        context.child("read").spawn(move |_| async move {
            let _permit = permit;
            let mut response = response;
            let result = tokio::select! {
                () = response.closed() => return,
                result = reader.get(public_key) => result,
            };
            let _ = response.send(result);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::BridgedAccountReader;
    use commonware_cryptography::Signer as _;
    use commonware_cryptography_curve25519::signing::SigningKey;
    use constantinople_mempool::webserver::{AccountReader as _, AccountsUnavailable};
    use constantinople_primitives::TransactionPublicKey;

    #[tokio::test]
    async fn bridged_reads_without_a_server_are_unavailable() {
        let public_key = TransactionPublicKey::ed25519(SigningKey::from_seed(0).public_key());
        let (reader, requests) = BridgedAccountReader::channel(1);

        // A queued lookup fills the queue, so the next one is unavailable.
        let mut queued = reader.get(public_key.clone());
        assert!(futures::poll!(queued.as_mut()).is_pending());
        assert_eq!(
            reader.get(public_key.clone()).await,
            Err(AccountsUnavailable)
        );

        // Without a server, queued and new lookups are unavailable.
        drop(requests);
        assert_eq!(queued.await, Err(AccountsUnavailable));
        assert_eq!(reader.get(public_key).await, Err(AccountsUnavailable));
    }
}
