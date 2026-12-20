//! Interface between authenticated HTTP ingress and the validator report service.

use super::admission::TaggedTransactions;
use axum::http::StatusCode;
use commonware_cryptography::Hasher;
use constantinople_primitives::SignedTransaction;
use futures::future::BoxFuture;
use std::{future::Future, sync::Arc};

type Result<H> = std::result::Result<Vec<SignedTransaction<H>>, StatusCode>;
type Collect<H> = dyn Fn(TaggedTransactions<H>) -> BoxFuture<'static, Result<H>> + Send + Sync;

/// Collects the authenticated reports required to propose an admitted batch.
///
/// Only the validator owns the authenticated peer channel and voter setup. The
/// HTTP server awaits its decision before handing anything to the pool.
pub struct Authorizer<H: Hasher>(Arc<Collect<H>>);

impl<H: Hasher> Authorizer<H> {
    pub fn new<F, Fut>(collect: F) -> Self
    where
        F: Fn(TaggedTransactions<H>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<H>> + Send + 'static,
    {
        Self(Arc::new(move |rows| Box::pin(collect(rows))))
    }

    pub(super) async fn authorize(&self, rows: TaggedTransactions<H>) -> Result<H> {
        self.0(rows).await
    }

    #[cfg(test)]
    pub(super) fn for_test(
        collect: impl Fn(TaggedTransactions<H>) -> Result<H> + Send + Sync + 'static,
    ) -> Self {
        Self::new(move |rows| std::future::ready(collect(rows)))
    }
}
