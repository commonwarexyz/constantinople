//! Ring-pattern transaction signing and batch sizing.

use crate::accounts::{LocalAccount, TaggedAccount};
use commonware_codec::Write as _;
use commonware_cryptography::blake3::Digest;
use commonware_cryptography_blake3::Blake3;
use commonware_parallel::Strategy;
use commonware_utils::Participant;
use constantinople_auth::Submission;
use constantinople_primitives::{
    AccountKey, Sealable as _, SignedTransaction, TRANSACTION_NAMESPACE, Transaction,
    TransactionPublicKey, Wallet,
};
use core::num::NonZeroU64;

/// Concrete signed transaction type.
pub type Tx = SignedTransaction<Blake3>;

pub type MacSubmission = Submission<Tx>;

/// The fixed MAC account ring of one submitter.
pub enum MacAccounts {
    Tagged(Vec<TaggedAccount>),
    Local(Vec<LocalAccount>),
}

impl MacAccounts {
    pub const fn len(&self) -> usize {
        match self {
            Self::Tagged(accounts) => accounts.len(),
            Self::Local(accounts) => accounts.len(),
        }
    }

    /// Walk the ring in order. Each traversal consumes one new nonce per sender,
    /// including when a jittered batch crosses the end of the ring.
    pub fn batch(
        &self,
        strategy: &impl Strategy,
        proposer: Participant,
        value: NonZeroU64,
        next: &mut u64,
        count: usize,
    ) -> Vec<MacSubmission> {
        let start = *next;
        *next = start.checked_add(count as u64).expect("ring exhausted");
        let n = self.len() as u64;
        strategy.map_collect_vec(start..*next, |position| {
            let sender = position % n;
            let recipient = ((sender + 1) % n) as usize;
            let sender = sender as usize;
            let nonce = position / n;
            match self {
                Self::Tagged(accounts) => {
                    let account = &accounts[sender];
                    let tx =
                        mac_transaction(&account.sender, accounts[recipient].address, value, nonce);
                    let digest = *tx.message_digest();
                    Submission::new(&account.keys, proposer, tx, digest.as_ref())
                }
                Self::Local(accounts) => {
                    let account = &accounts[sender];
                    let tx =
                        mac_transaction(&account.sender, accounts[recipient].address, value, nonce);
                    let digest = *tx.message_digest();
                    let mut message = [0; Transaction::<Digest>::MAC_SIZE];
                    tx.value().write(&mut message.as_mut_slice());
                    account
                        .wallet
                        .submit(&account.key, tx, &message, digest.as_ref())
                }
            }
        })
    }
}

fn mac_transaction(
    sender: &TransactionPublicKey,
    recipient: AccountKey,
    value: NonZeroU64,
    nonce: u64,
) -> Tx {
    let transaction = Transaction::mac(sender.clone(), recipient, value, nonce);
    Tx::new_mac(transaction.seal(&mut Blake3::default()))
}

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
    use crate::{
        accounts::{generate_accounts, generate_tagged_accounts},
        enroll::{Stream, tests::Validators},
    };
    use commonware_codec::{Decode, Encode, EncodeSize, RangeCfg};
    use commonware_parallel::Sequential;
    use constantinople_primitives::verify_transaction_batch;

    #[test]
    fn tagged_batches_use_canonical_sender_keys_and_sequential_nonces_across_wraps() {
        let validators = Validators::new();
        let keys: Vec<_> = validators
            .secrets
            .iter()
            .map(|secret| secret.public_key())
            .collect();
        let accounts = MacAccounts::Tagged(generate_tagged_accounts(&Sequential, 3, &keys));
        let proposer = Participant::new(37);
        let mut next = 0;
        let first = accounts.batch(&Sequential, proposer, NonZeroU64::MIN, &mut next, 5);
        let second = accounts.batch(&Sequential, proposer, NonZeroU64::MIN, &mut next, 4);
        for (position, upload) in first.iter().chain(&second).enumerate() {
            let tx = &upload.transaction;
            let sender = tx.value().sender().unwrap().as_x25519().unwrap();
            let validator_key = validators.secrets[usize::from(proposer)]
                .with_user(TRANSACTION_NAMESPACE, &sender)
                .unwrap();
            let recipient = first[(position + 1) % 3]
                .transaction
                .value()
                .sender()
                .unwrap();
            assert_eq!(
                tx.value().recipient(),
                AccountKey::from_public_key(recipient)
            );
            assert_eq!(tx.value().nonce(), Some((position / 3) as u64));
            assert_eq!(tx.encode().len(), Transaction::<Digest>::MAC_SIZE);
            assert_eq!(
                upload.authenticator.encode_size() - upload.authenticator.len().encode_size(),
                132
            );
            assert_eq!(upload.proposer, proposer);
            assert!(
                upload
                    .admit(
                        proposer,
                        &validator_key,
                        tx.message_digest().as_ref(),
                        keys.len()
                    )
                    .is_ok()
            );
        }

        let fresh = MacAccounts::Tagged(generate_tagged_accounts(&Sequential, 3, &keys));
        let first_fresh = fresh.batch(&Sequential, proposer, NonZeroU64::MIN, &mut 0, 1);
        assert_ne!(
            first_fresh[0].transaction.value().sender(),
            first[0].transaction.value().sender()
        );
    }

    #[test]
    fn local_batches_authenticate_the_canonical_payment_at_the_designated_proposer() {
        let validators = Validators::new();
        let proposer = Participant::new(49);
        let accounts = MacAccounts::Local(validators.enroll(Stream { proposer, count: 2 }));
        let batch = accounts.batch(&Sequential, proposer, NonZeroU64::MIN, &mut 0, 3);
        for (index, upload) in batch.iter().enumerate() {
            let tx = &upload.transaction;
            let (sender, bound_proposer) = tx.value().sender().unwrap().as_local_mac().unwrap();
            let validator_key = validators.secrets[usize::from(proposer)]
                .with_user(TRANSACTION_NAMESPACE, &sender)
                .unwrap();
            let recipient = batch[(index + 1) % 2].transaction.value().sender().unwrap();
            assert_eq!(
                tx.value().recipient(),
                AccountKey::from_public_key(recipient)
            );
            assert_eq!(tx.value().nonce(), Some((index / 2) as u64));
            assert_eq!(bound_proposer, proposer);
            assert_eq!(upload.proposer, proposer);
            assert!(tx.is_local_mac());
            assert_eq!(
                upload.authenticator.encode_size() - upload.authenticator.len().encode_size(),
                800
            );
            assert!(
                upload
                    .verify_channel(
                        validators.network,
                        proposer,
                        &validator_key,
                        tx.message_digest().as_ref()
                    )
                    .is_ok()
            );
            assert!(validators.nodes[usize::from(proposer)].screen(
                sender,
                &tx.value().encode(),
                &upload.authenticator
            ));
        }
    }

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
