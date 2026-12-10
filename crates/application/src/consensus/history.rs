//! Transaction-history range helpers.

use super::db::TransactionHistoryTarget;
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_storage::mmr;
use commonware_utils::non_empty_range;
use constantinople_primitives::SealedBlock;

/// The transaction-history sync target at the end of `range`.
///
/// A compact database retains only its last commit, so its target covers that one operation.
pub(super) fn header_range_to_target<D>(
    root: D,
    range: commonware_utils::range::NonEmptyRange<u64>,
) -> TransactionHistoryTarget<D>
where
    D: Digest,
{
    let end = range.end();
    TransactionHistoryTarget {
        root,
        range: non_empty_range!(mmr::Location::new(end - 1), mmr::Location::new(end)),
    }
}

pub(super) fn parent_transactions_inactivity_floor<C, P, H>(
    parent: &SealedBlock<C, P, H>,
) -> mmr::Location
where
    C: Digest,
    P: PublicKey,
    H: Hasher,
{
    let parent_body_len = u64::try_from(parent.body.len()).expect("transaction count exceeded u64");
    let floor = parent
        .header
        .transactions_range
        .end()
        .checked_sub(parent_body_len)
        .and_then(|end| end.checked_sub(1))
        .expect("parent transaction range must include the parent commit");
    mmr::Location::new(floor)
}
