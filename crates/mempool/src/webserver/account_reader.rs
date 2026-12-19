//! Read-only account lookup for the mempool HTTP server.

use constantinople_primitives::{Account, TransactionPublicKey};
use futures::future::BoxFuture;

/// Reads committed account state. Backed by the validator's state database.
pub trait AccountReader: Send + Sync + 'static {
    /// Returns `Ok(None)` for an unwritten account and an error if the database is unavailable.
    fn get<'a>(
        &'a self,
        public_key: TransactionPublicKey,
    ) -> BoxFuture<'a, Result<Option<Account>, axum::BoxError>>;
}
