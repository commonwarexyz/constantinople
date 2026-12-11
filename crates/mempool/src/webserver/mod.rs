//! Mempool webserver actor.
//!
//! Accepts signed transactions over HTTP, verifies them, and serves
//! batches to the consensus layer via [`TransactionSource`](crate::TransactionSource).
//!
//! # Architecture
//!
//! - **HTTP handlers** (an axum router served by `commonware_http`) run as
//!   runtime tasks and verify transactions on the strategy's pool.
//! - **Actor** owns byte-bounded foreground and background FIFO pools and processes submit,
//!   propose, and report messages from a single channel.
//! - **Mailbox** is the cloneable handle that implements
//!   [`TransactionSource`](crate::TransactionSource) and
//!   [`Reporter`](commonware_consensus::Reporter).

use derive_more::Display;

mod account_reader;
pub use account_reader::{AccountReader, AccountsUnavailable};

pub mod admission;

mod actor;
pub use actor::{Actor, Config, TxStatus};

mod mailbox;
pub use mailbox::{ActorReceiver, Mailbox};

mod http;

/// Error returned by mempool submission calls.
#[derive(Debug, Display)]
pub enum SubmitError {
    /// One or more transactions failed to decode or had an invalid signature.
    #[display("bad request")]
    BadRequest,
    /// The batch exceeds the transaction byte budget derived from the server's
    /// encoded-block limit.
    #[display("payload too large")]
    PayloadTooLarge,
    /// The server's pool is full.
    #[display("service unavailable")]
    ServiceUnavailable,
    /// The server encountered an internal error.
    #[display("internal server error")]
    InternalServerError,
    /// HTTP transport error.
    #[display("http error: {_0}")]
    Http(Box<dyn std::error::Error + Send + Sync>),
    /// Failed to parse the response body.
    #[display("invalid response: {_0}")]
    InvalidResponse(serde_json::Error),
    /// The server returned an unexpected status code.
    #[display("unexpected status {_0}")]
    Unexpected(u16),
}
