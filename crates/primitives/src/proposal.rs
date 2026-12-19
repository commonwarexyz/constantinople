//! Proposal budgets for the canonical BLAKE3 and SLH-DSA validator stack.

use crate::{StateSyncProof, Transaction, TransactionSignature, epoch::Identity};
use commonware_codec::{EncodeSize, FixedSize, varint::UInt};
use commonware_consensus::types::coding::COMMITMENT_SIZE;
use commonware_cryptography::blake3;

/// Maximum encoded block size accepted by consensus, including its header and body framing.
pub const MAXIMUM_BLOCK_SIZE: usize = 31 * 1024 * 1024;

/// Maximum encoded application message accepted by the validator network.
pub const MAXIMUM_MESSAGE_SIZE: u32 = 32 * 1024 * 1024;

/// Transaction-byte budget after reserving space for block framing.
///
/// Returns `None` if the block budget exceeds the consensus limit or cannot
/// accommodate the largest header and an empty body.
pub fn max_transaction_bytes(block_bytes: usize) -> Option<usize> {
    if block_bytes > MAXIMUM_BLOCK_SIZE {
        return None;
    }
    let body_bytes = block_bytes
        .checked_sub(maximum_header_size())?
        .checked_sub(StateSyncProof::<blake3::Digest>::max_encode_size())?;

    // Counting minimum-size transactions reserves enough two-byte prefixes for any signature mix.
    let minimum_transaction = Transaction::<blake3::Digest>::SIZE + TransactionSignature::MIN_SIZE;
    let max_transaction_count = body_bytes / minimum_transaction;
    let framing = max_transaction_count.encode_size()
        + max_transaction_count * minimum_transaction.encode_size();
    body_bytes.checked_sub(framing)
}

fn maximum_header_size() -> usize {
    // Epoch and the two views use varints. The remaining header counters are fixed width.
    3 * UInt(u64::MAX).encode_size()
        + Identity::SIZE
        + COMMITMENT_SIZE
        + 3 * blake3::Digest::SIZE
        + 6 * u64::SIZE
        + 1
        + crate::epoch::Checkpoint::SIZE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Block, Header, SealedBlock, SignedTransaction, StateSyncProof};
    use commonware_codec::Encode;
    use commonware_coding_reed_solomon::ReedSolomon;
    use commonware_consensus::{
        simplex::types::Context,
        types::{Epoch, Round, View, coding::Commitment as CodingCommitment},
    };
    use commonware_cryptography::{Digest, Signer};
    use commonware_cryptography_blake3::Blake3;
    use commonware_utils::non_empty_range;
    use std::num::NonZeroU64;

    type Commitment = CodingCommitment<
        SealedBlock<blake3::Digest, Identity, Blake3>,
        ReedSolomon<Blake3>,
        Blake3,
    >;

    fn maximum_header() -> Header<Commitment, blake3::Digest, Identity> {
        Header {
            context: Context {
                round: Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
                leader: crate::epoch::PrivateKey::from_seed(0).public_key(),
                parent: (View::new(u64::MAX), Commitment::default()),
            },
            parent: blake3::Digest::EMPTY,
            height: u64::MAX,
            timestamp: u64::MAX,
            state_root: blake3::Digest::EMPTY,
            state_range: non_empty_range!(u64::MAX - 1, u64::MAX),
            transactions_root: blake3::Digest::EMPTY,
            next_epoch: Some(crate::epoch::Checkpoint {
                epoch: 1,
                participants: 4,
                root: [42; 32].into(),
            }),
            transactions_range: non_empty_range!(u64::MAX - 1, u64::MAX),
        }
    }

    fn signature_size_extremes() -> [SignedTransaction<Blake3>; 2] {
        let wallet = crate::Wallet::new([1; 32], 0).unwrap();
        let minimum = wallet
            .sign_reserved(
                crate::SLOT_COUNT as u64,
                crate::AccountKey::from([1; 32]),
                NonZeroU64::MIN,
                1,
            )
            .unwrap();
        let maximum = crate::Wallet::new([7; 32], 3)
            .unwrap()
            .sign_reserved(0, crate::AccountKey::from([1; 32]), NonZeroU64::MIN, 0)
            .unwrap();
        assert_eq!(
            minimum.encode_size(),
            Transaction::<blake3::Digest>::SIZE + TransactionSignature::MIN_SIZE
        );
        assert_eq!(
            maximum.encode_size(),
            Transaction::<blake3::Digest>::SIZE + TransactionSignature::MAX_SIZE
        );
        [minimum, maximum]
    }

    fn maximum_state_sync() -> StateSyncProof<blake3::Digest> {
        let mut proof = StateSyncProof::initial::<Blake3>();
        proof.witness.partial_chunk.as_mut().unwrap().0 = u64::MAX;
        proof
    }

    #[test]
    fn empty_block_bound_matches_maximum_header_codec() {
        let block = Block::<_, _, Blake3>::new(maximum_header(), Vec::new(), maximum_state_sync());
        assert_eq!(
            maximum_header_size()
                + StateSyncProof::<blake3::Digest>::max_encode_size()
                + 0usize.encode_size(),
            block.encode().len()
        );
        assert_eq!(max_transaction_bytes(block.encode().len()), Some(0));
        assert_eq!(max_transaction_bytes(block.encode().len() - 1), None);
    }

    #[test]
    fn selection_budget_fits_encoded_blocks() {
        let transactions = signature_size_extremes();
        let minimum_size = transactions[0].encode_size();
        let maximum_size = transactions[1].encode_size();
        assert_eq!(minimum_size.encode_size(), 2);
        assert_eq!(maximum_size.encode_size(), 2);

        for pattern in [&transactions[..1], &transactions[1..], &transactions[..]] {
            for block_budget in [
                512,
                8192,
                19232,
                19381,
                8_000_000,
                8 << 20,
                MAXIMUM_BLOCK_SIZE,
            ] {
                let budget = max_transaction_bytes(block_budget).unwrap();
                let mut filled = 0;
                let mut body = Vec::new();
                for transaction in pattern.iter().cycle() {
                    let size = transaction.encode_size();
                    if filled + size > budget {
                        break;
                    }
                    filled += size;
                    body.push(transaction.clone());
                }
                let block = Block::new(maximum_header(), body, maximum_state_sync());
                assert!(
                    block.encode().len() <= block_budget,
                    "transaction budget {budget} exceeded block budget {block_budget}",
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_block_budgets() {
        for budget in [0, MAXIMUM_BLOCK_SIZE + 1, usize::MAX] {
            assert_eq!(max_transaction_bytes(budget), None);
        }
    }
}
