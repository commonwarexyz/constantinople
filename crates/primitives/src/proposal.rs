//! Proposal budgets for the canonical BLAKE3 and SLH-DSA validator stack.

use crate::{
    StateSyncProof, Transaction, TransactionSignature, approval::MAX_BLOCK_MACS, epoch::Identity,
};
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
    let body_bytes = body_budget(block_bytes)?;

    // The shortest payment needs the most two-byte prefixes per block.
    let minimum_transaction = Transaction::<blake3::Digest>::MIN_SIZE + TransactionSignature::SIZE;
    let max_transaction_count = body_bytes / minimum_transaction;
    let framing = max_transaction_count.encode_size()
        + max_transaction_count * minimum_transaction.encode_size();
    body_bytes.checked_sub(framing)
}

/// Transaction and approval byte budget for a block that can carry MAC and WOTS+C payments.
///
/// Approval bytes include any increase to the leading transaction's length prefix.
/// The budget also keeps a selection of the shortest payments within the MAC entry limit.
pub fn max_mac_transaction_bytes(block_bytes: usize) -> Option<usize> {
    let body_bytes = body_budget(block_bytes)?;
    let mac_size = Transaction::<blake3::Digest>::MAC_SIZE;
    // Every MAC payment uses one base prefix byte per 81 payload bytes. WOTS+C pays
    // two base prefix bytes per 410 bytes or more, so MAC bounds the overhead.
    let max_count = body_bytes / (mac_size + 1);
    let framed = body_bytes.checked_sub(max_count.encode_size())?;
    let transaction_bytes = framed - framed.div_ceil(mac_size + 1);
    let max_mac_bytes = (MAX_BLOCK_MACS + 1) * mac_size - 1;
    Some(transaction_bytes.min(max_mac_bytes))
}

fn body_budget(block_bytes: usize) -> Option<usize> {
    if block_bytes > MAXIMUM_BLOCK_SIZE {
        return None;
    }
    block_bytes
        .checked_sub(maximum_header_size())?
        .checked_sub(StateSyncProof::<blake3::Digest>::max_encode_size())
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
    use crate::{Block, Header, Sealable, SealedBlock, SignedTransaction, StateSyncProof};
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

    fn transaction_size_extremes() -> [SignedTransaction<Blake3>; 2] {
        let wallet = crate::Wallet::new([1; 32]);
        let minimum = wallet
            .sign_reserved(
                crate::SLOT_COUNT as u64,
                crate::AccountKey::from([1; 32]),
                NonZeroU64::MIN,
            )
            .unwrap();
        let maximum = crate::Wallet::new([7; 32])
            .sign_reserved(0, crate::AccountKey::from([1; 32]), NonZeroU64::MIN)
            .unwrap();
        assert_eq!(
            minimum.encode_size(),
            Transaction::<blake3::Digest>::MIN_SIZE + TransactionSignature::SIZE
        );
        assert_eq!(
            maximum.encode_size(),
            Transaction::<blake3::Digest>::MAX_SIZE + TransactionSignature::SIZE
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
        assert_eq!(max_mac_transaction_bytes(block.encode().len()), Some(0));
        assert_eq!(max_transaction_bytes(block.encode().len() - 1), None);
        assert_eq!(max_mac_transaction_bytes(block.encode().len() - 1), None);
    }

    #[test]
    fn selection_budget_fits_encoded_blocks() {
        let transactions = transaction_size_extremes();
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
    fn mixed_selection_budget_fits_at_mac_frame_boundaries() {
        let channel = constantinople_auth::PrivateKey::from([5; 32]).public_key();
        let tx = Transaction::mac(
            crate::TransactionPublicKey::x25519(channel),
            crate::AccountKey::from([1; 32]),
            NonZeroU64::MIN,
            0,
        );
        let mac = SignedTransaction::new_mac(tx.seal(&mut Blake3::default()));
        let [wots, _] = transaction_size_extremes();
        let mixed = [mac.clone(), wots];
        let framing = maximum_header_size() + StateSyncProof::<blake3::Digest>::max_encode_size();
        let mac_frame = mac.encode_size() + mac.encode_size().encode_size();
        for pattern in [std::slice::from_ref(&mac), &mixed] {
            // Check both sides of lazy-frame boundaries and the two-byte body count.
            for body_bytes in (0..=2 * mac_frame).chain(127 * mac_frame..=129 * mac_frame) {
                let block_budget = framing + 1 + body_bytes;
                let budget = max_mac_transaction_bytes(block_budget).unwrap();
                let mut filled = 0;
                let mut body = Vec::new();
                for tx in pattern.iter().cycle() {
                    let size = tx.encode_size();
                    if filled + size > budget {
                        break;
                    }
                    filled += size;
                    body.push(tx.clone());
                }
                let block = Block::new(maximum_header(), body, maximum_state_sync());
                assert!(block.encode_size() <= block_budget);
            }
        }
    }

    #[test]
    fn rejects_invalid_block_budgets() {
        for budget in [0, MAXIMUM_BLOCK_SIZE + 1, usize::MAX] {
            assert_eq!(max_transaction_bytes(budget), None);
            assert_eq!(max_mac_transaction_bytes(budget), None);
        }
    }

    #[test]
    fn mixed_selection_budget_respects_mac_entry_limit() {
        let budget = max_mac_transaction_bytes(MAXIMUM_BLOCK_SIZE).unwrap();
        assert!(budget / Transaction::<blake3::Digest>::MAC_SIZE <= MAX_BLOCK_MACS);
    }
}
