//! Genesis block construction.

use super::db::{StateSyncTarget, TransactionHistoryTarget};
use commonware_consensus::{
    simplex::types::Context,
    types::{Round, View},
};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_utils::non_empty_range;
use constantinople_primitives::{Block, Header, Sealable, SealedBlock, StateSyncProof};

/// Creates the genesis block.
pub fn genesis_block<C, P, H>(
    hasher: &mut H,
    leader: P,
    timestamp: u64,
    state_target: StateSyncTarget<H::Digest>,
    transactions_target: TransactionHistoryTarget<H::Digest>,
) -> SealedBlock<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    genesis_block_with_parent(
        hasher,
        leader,
        (View::zero(), C::EMPTY),
        timestamp,
        state_target,
        transactions_target,
    )
}

/// Creates the genesis block with an explicit consensus parent.
pub fn genesis_block_with_parent<C, P, H>(
    hasher: &mut H,
    leader: P,
    parent: (View, C),
    timestamp: u64,
    state_target: StateSyncTarget<H::Digest>,
    transactions_target: TransactionHistoryTarget<H::Digest>,
) -> SealedBlock<C, P, H>
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    let state_sync = StateSyncProof::initial::<H>();
    assert_eq!(state_target.root, state_sync.ops_root);
    assert_eq!(*state_target.range.start(), 0);
    assert_eq!(*state_target.range.end(), 1);
    let header = Header {
        context: Context {
            round: Round::zero(),
            leader,
            parent,
        },
        parent: H::Digest::EMPTY,
        height: 0,
        timestamp,
        state_root: state_sync.root::<H>(),
        state_range: non_empty_range!(*state_target.range.start(), *state_target.range.end()),
        transactions_root: transactions_target.root,
        next_epoch: None,
        transactions_range: non_empty_range!(0, *transactions_target.range.end()),
    };

    Block::<C, P, H>::new(header, Vec::new(), state_sync).seal(hasher)
}
