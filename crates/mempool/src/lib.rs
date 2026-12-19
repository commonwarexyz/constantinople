#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]

use commonware_consensus::{Reporter, simplex::marshal::Update, types::Round};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use constantinople_primitives::{Header, LazySignedTransaction, SealedBlock};
use std::future::Future;

/// Supplies transactions for block proposals and finalized block updates.
pub trait TransactionSource<C, P, H>:
    Reporter<Activity = Update<SealedBlock<C, P, H>>> + Send + 'static
where
    C: Digest,
    H: Hasher,
    P: PublicKey,
{
    /// Returns the transactions to include in the next proposal, each decoded and with its
    /// signature accepted, held in the handle a block body stores so the proposal can take them
    /// without copying.
    ///
    /// Returned transactions should keep no other bytes alive. Each carries its encoding in a
    /// buffer that holds only transactions of this response (see
    /// [`LazySignedTransaction::pack`]), and its decoded value is not a view into a larger
    /// buffer. A block that keeps all of them then encodes by copying those buffers, which stay
    /// alive for as long as the block does.
    ///
    /// `round` is the consensus round the proposal targets. Speculative
    /// pre-builds call this before the round is entered and before `parent`
    /// certifies, so implementations must not assume the round is live or
    /// that `parent` will finalize. A caller may also abandon a build, so
    /// returned transactions may never be proposed and are not handed back.
    ///
    /// `filled` is the sum of encoded signed transaction sizes already in the
    /// proposal. The implementation must stay within its transaction byte
    /// budget minus `filled`, including for an empty proposal. This budget
    /// excludes block framing, which callers must reserve separately.
    fn propose(
        &mut self,
        parent: &Header<C, H::Digest, P>,
        round: Round,
        filled: usize,
    ) -> impl Future<Output = Vec<LazySignedTransaction<H>>> + Send;
}

#[cfg(feature = "mocks")]
pub mod mocks;

pub mod webserver;
