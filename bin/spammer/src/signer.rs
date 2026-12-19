//! Ring-pattern transaction signing and batch sizing.

use commonware_cryptography_blake3::Blake3;
use commonware_parallel::Strategy;
use constantinople_primitives::{
    SignedTransaction, TRANSACTION_NAMESPACE, Transaction, TransactionPublicKey, Wallet,
};
use core::num::NonZeroU64;

/// Concrete signed transaction type.
pub type Tx = SignedTransaction<Blake3>;

/// Signs one transaction for a single sender in the ring.
fn sign_one(sender: &Wallet, recipient: TransactionPublicKey, value: NonZeroU64) -> Tx {
    let tx = Transaction::new(sender.public_key(), recipient, value);
    tx.seal_and_sign(sender, TRANSACTION_NAMESPACE, &mut Blake3::default())
        .expect("the current ring has a slot for every transfer")
}

/// Sign one traversal of the ring at a time. Each parallel worker gets a distinct
/// wallet, so a later payment can never acquire an earlier position in its slot.
pub fn sign_batch<St: Strategy>(
    strategy: &St,
    accounts: &[Wallet],
    value: NonZeroU64,
    cursor: &mut usize,
    count: usize,
) -> Vec<Tx> {
    assert!(!accounts.is_empty(), "need at least one account");
    assert!(count > 0, "need at least one transaction");

    let n = accounts.len();
    let mut batch = Vec::with_capacity(count);
    while batch.len() < count {
        let take = n.min(count - batch.len());
        let start = *cursor;
        batch.extend(strategy.map_collect_vec(0..take, |offset| {
            let i = (start + offset) % n;
            sign_one(&accounts[i], accounts[(i + 1) % n].public_key(), value)
        }));
        *cursor = (start + take) % n;
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::generate_accounts;
    use commonware_codec::{Decode, Encode, RangeCfg};
    use commonware_parallel::Sequential;
    use constantinople_primitives::verify_transaction_batch;

    #[test]
    fn sign_produces_correct_count() {
        let accounts = generate_accounts(5, &commonware_parallel::Sequential);
        let value = NonZeroU64::new(1).unwrap();
        let mut cursor = 0;
        let txs = sign_batch(&Sequential, &accounts, value, &mut cursor, 15);
        assert_eq!(txs.len(), 5 * 3);
    }

    #[test]
    fn single_round_produces_one_tx_per_account() {
        let accounts = generate_accounts(10, &commonware_parallel::Sequential);
        let value = NonZeroU64::new(1).unwrap();
        let mut cursor = 0;
        let txs = sign_batch(&Sequential, &accounts, value, &mut cursor, 10);
        assert_eq!(txs.len(), 10);
        for tx in &txs {
            assert_eq!(tx.value().key.position, 0);
        }
    }

    #[test]
    fn parallel_batches_preserve_position_order_across_ring_wraps() {
        let accounts = generate_accounts(3, &commonware_parallel::Sequential);
        let value = NonZeroU64::new(1).unwrap();
        let mut cursor = 0;
        let strategy =
            commonware_parallel::Rayon::new(commonware_parallel::rayon::ThreadPoolBuilder::new(
                std::num::NonZeroUsize::new(3).unwrap(),
            ))
            .unwrap();
        let txs = sign_batch(&strategy, &accounts, value, &mut cursor, 60);
        for (idx, tx) in txs.iter().enumerate() {
            let round = (idx / 3) as u64;
            assert_eq!(tx.value().key.position, round);
        }
    }

    #[test]
    fn signed_transactions_survive_encode_decode_roundtrip() {
        let accounts = generate_accounts(5, &commonware_parallel::Sequential);
        let value = NonZeroU64::new(1).unwrap();
        let mut cursor = 0;
        let txs = sign_batch(&Sequential, &accounts, value, &mut cursor, 10);

        // Encode as the client would.
        let body = txs.as_slice().encode();

        // Decode as the server would.
        let max_transactions = txs.len();
        let cfg = (RangeCfg::new(1..=max_transactions), ());
        let decoded = Vec::<Tx>::decode_cfg(body, &cfg).expect("decode should succeed");
        assert_eq!(decoded.len(), txs.len());

        // Verify signatures as the server would (using Blake3, same as the validator).
        let lazy_decoded: Vec<_> = decoded
            .into_iter()
            .map(constantinople_primitives::LazySignedTransaction::new)
            .collect();
        assert!(
            verify_transaction_batch::<Blake3, _>(
                TRANSACTION_NAMESPACE,
                &lazy_decoded,
                &Sequential,
            ),
            "batch signature verification should pass"
        );
    }

    #[test]
    fn variable_batch_preserves_per_account_positions() {
        let accounts = generate_accounts(4, &commonware_parallel::Sequential);
        let value = NonZeroU64::new(1).unwrap();
        let mut cursor = 0;

        let first = sign_batch(&Sequential, &accounts, value, &mut cursor, 6);
        let second = sign_batch(&Sequential, &accounts, value, &mut cursor, 3);

        assert_eq!(first.len(), 6);
        assert_eq!(second.len(), 3);
        assert_eq!(cursor, 1);

        let observed: Vec<_> = first
            .iter()
            .chain(second.iter())
            .map(|tx| tx.value().key.position)
            .collect();
        assert_eq!(observed, vec![0, 0, 0, 0, 1, 1, 1, 1, 2]);
    }
}
