//! Read-only account lookup for the mempool HTTP server.

use constantinople_primitives::{Account, TransactionPublicKey};
use futures::future::BoxFuture;

/// The account state could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountsUnavailable;

/// Reads committed account state. Backed by the validator's state database.
pub trait AccountReader: Send + Sync + 'static {
    /// Returns the account for `public_key`, `None` if it has not been written,
    /// or [`AccountsUnavailable`] if the state cannot be read.
    fn get<'a>(
        &'a self,
        public_key: TransactionPublicKey,
    ) -> BoxFuture<'a, Result<Option<Account>, AccountsUnavailable>>;
}
