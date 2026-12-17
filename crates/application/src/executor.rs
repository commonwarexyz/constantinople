//! Transfer settlement rules for the Constantinople account model.
//!
//! [`PreparedTransfer`] is the account-level view of one signed transaction. It implements
//! [`Transfer`], so a block body settles with [`commonware_glue::transfers`]: verifiers settle a
//! body as one batch with [`Plan`](transfers::Plan), and proposers choose a body with
//! [`Selection`](transfers::Selection). `consensus::execution` drives both against the state
//! database.
//!
//! A block settles against the accounts it starts from. Each sender consumes its payments'
//! nonces in block order through [`Nonce::consume`](constantinople_primitives::Nonce::consume).
//! Every transfer debits its sender and credits its recipient by its value, even when they are the
//! same account. A sender's debits must fit the balance it held at the start of the block, so a
//! credit received in the block, including a self-transfer's, cannot fund a debit in the same
//! block. Every final balance must fit in a `u64`.
//!
//! A maintenance signature resets all signing slots without touching balance or payment nonce.
//! Every accepted transaction increments the history count of each distinct participant once.
//! Counts cannot wrap: an exhausted sender or recipient rejects the transfer. An absent key reads
//! as [`Account::default`]. Every accepted participant differs from its starting account and the
//! default because its count increased, so settlement always writes it.

use commonware_cryptography::Hasher;
use commonware_glue::transfers::{self, Change, Transfer};
use commonware_storage::qmdb::any::batch::Slot;
use constantinople_primitives::{Account, AccountKey, KeyUse, SignedTransaction};

/// The account-level view of one transaction.
#[derive(Debug, Clone, Copy)]
pub struct PreparedTransfer {
    /// Sender account key.
    pub sender: AccountKey,
    /// Recipient account key.
    pub recipient: AccountKey,
    /// Amount transferred.
    pub value: u64,
    /// Sender nonce required by the transaction.
    pub nonce: u64,
    /// The signed key change, applied in block order.
    pub key: KeyUse,
}

/// Prepares one transaction for settlement, or returns `None` if its sender key does not decode.
pub fn prepare_transfer<H>(transaction: &SignedTransaction<H>) -> Option<PreparedTransfer>
where
    H: Hasher,
{
    let transfer = transaction.value();
    Some(PreparedTransfer {
        sender: AccountKey::from_public_key(transfer.sender_lazy().get()?),
        recipient: transfer.recipient(),
        value: transfer.value,
        key: transfer.key,
        nonce: transfer.nonce,
    })
}

/// A state account as [`commonware_glue::transfers`] settles it.
///
/// This crate can implement the settlement account trait only on its own types, so settlement runs
/// on this wrapper. The wrapper has the layout of [`Account`], so converting staged reads and
/// settled slots reuses their buffers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct TransferAccount(pub Account);

impl transfers::Account for TransferAccount {
    /// Only the sender changes signing state. A recipient just advances its history count.
    type Amount = u64;
    type Effect = Option<(KeyUse, Option<u64>)>;

    fn balance(&self) -> u64 {
        self.0.balance
    }

    fn set_balance(&mut self, balance: u64) {
        self.0.balance = balance;
    }

    fn apply(&mut self, effect: Self::Effect) -> bool {
        let Some(tx_count) = self.0.tx_count.checked_add(1) else {
            return false;
        };
        if effect.is_some_and(|(key, nonce)| !self.0.signing.apply(key, &mut self.0.nonce, nonce)) {
            return false;
        }
        self.0.tx_count = tx_count;
        true
    }
}

impl Transfer for PreparedTransfer {
    type Key = AccountKey;
    type Account = TransferAccount;

    /// A wallet reset has one participant and changes neither balance nor payment nonce.
    /// A self-transfer credits its sender without applying a second effect.
    fn changes(&self) -> impl Iterator<Item = (&AccountKey, Change<TransferAccount>)> {
        let credit = Change::credit(self.value);
        let credit = if self.sender == self.recipient {
            credit
        } else {
            credit.with_effect(None)
        };
        [
            (
                &self.sender,
                Change::debit(self.value)
                    .with_effect(Some((self.key, (self.value != 0).then_some(self.nonce)))),
            ),
            (&self.recipient, credit),
        ]
        .into_iter()
    }
}

/// Wraps staged account reads for settlement.
pub fn starting_accounts(reads: Vec<Option<Account>>) -> Vec<Option<TransferAccount>> {
    reads
        .into_iter()
        .map(|read| read.map(TransferAccount))
        .collect()
}

/// Unwraps settled slots for the state batch to merkleize.
pub fn account_slots(slots: Vec<Slot<TransferAccount>>) -> Vec<Slot<Account>> {
    slots
        .into_iter()
        .map(|slot| match slot {
            Slot::Keep => Slot::Keep,
            Slot::Put(TransferAccount(account)) => Slot::Put(account),
            Slot::Delete => Slot::Delete,
        })
        .collect()
}

#[cfg(test)]
mod tests;
