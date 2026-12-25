//! Transfer settlement rules for the Constantinople account model.
//!
//! Proposers track accounts in block order and record each accepted payment's
//! history indices as they go. Verifiers use [`PreparedTransfer`] with
//! [`Plan`](transfers::Plan) to settle the entire body independently.
//!
//! Each sender advances its signing slots in block order through
//! [`SigningState::apply`](constantinople_primitives::SigningState::apply).
//! Every transfer debits its sender and credits its recipient by its value, even when they are the
//! same account. A sender's debits must fit the balance it held at the start of the block, so a
//! credit received in the block, including a self-transfer's, cannot fund a debit in the same
//! block. Every final balance must fit in a `u64`.
//!
//! A maintenance signature resets all signing slots without moving funds.
//! Every accepted transaction increments the history count of each distinct participant once.
//! Counts cannot wrap: an exhausted sender or recipient rejects the transfer. An absent key reads
//! as [`Account::default`]. Every accepted participant differs from its starting account and the
//! default because its count increased, so settlement always writes it.

use ahash::RandomState;
use commonware_cryptography::Hasher;
use commonware_glue::transfers::{self, Change, Transfer};
use commonware_storage::qmdb::any::batch::Slot;
use commonware_utils::{Widen, handles::Table};
use constantinople_primitives::{
    Account, AccountKey, DEFAULT_ACCOUNT_BALANCE, KeyUse, SignedTransaction,
};

/// The account-level view of one transaction.
#[derive(Debug, Clone)]
pub struct PreparedTransfer {
    /// Sender account key.
    pub sender: AccountKey,
    /// Recipient account key.
    pub recipient: AccountKey,
    /// Amount transferred.
    pub value: u64,
    /// The signed key change, applied in block order.
    pub key: KeyUse,
}

/// Pairs the transfer with the key change applied to its sender.
pub fn prepare_transfer<H>(transaction: &SignedTransaction<H>) -> PreparedTransfer
where
    H: Hasher,
{
    let transfer = transaction.value();
    PreparedTransfer {
        sender: transfer.sender(),
        recipient: transfer.recipient(),
        value: transfer.value,
        key: transfer.key.clone(),
    }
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
    type Effect = Option<KeyUse>;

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
        if effect.is_some_and(|key| !self.0.signing.apply(&key)) {
            return false;
        }
        self.0.tx_count = tx_count;
        true
    }
}

impl Transfer for PreparedTransfer {
    type Key = AccountKey;
    type Account = TransferAccount;

    /// A wallet reset has one participant and leaves its balance unchanged.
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
                Change::debit(self.value).with_effect(Some(self.key.clone())),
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

/// The proposer stages a key once across all refill rounds.
///
/// ```text
/// key -> index -> keys[i]      staged key
///              -> accounts[i]  balance, signing state and history so far
///              -> budgets[i]   unspent portion of the starting balance
/// ```
#[derive(Default)]
pub(crate) struct Selection {
    // Only the handle and its hash metadata live in the lookup table.
    // Full keys stay in staging order and decide equality on every hit.
    index: Table<u32>,
    hashes: RandomState,
    previous_sender: Option<usize>,
    keys: Vec<AccountKey>,
    accounts: Vec<Option<Account>>,
    budgets: Vec<Budget>,
}

struct Budget {
    /// Starting balance less all accepted debits, including self-transfers.
    remaining: u64,
    changed: bool,
}

impl Selection {
    pub(crate) fn reserve(&mut self, candidates: usize) {
        self.index.reserve(candidates, |i| {
            self.hashes.hash_one(self.keys[Widen::widen(i)].as_ref())
        });
        self.keys.reserve(candidates);
    }

    fn index(&mut self, key: AccountKey) -> usize {
        let hash = self.hashes.hash_one(key.as_ref());
        let keys = &self.keys;
        let (i, inserted) = self.index.find_or_insert(
            hash,
            |i| keys[Widen::widen(i)] == key,
            u32::try_from(keys.len()).expect("proposal account index exceeds u32"),
            |i| self.hashes.hash_one(keys[Widen::widen(i)].as_ref()),
        );
        if inserted {
            self.keys.push(key);
        }
        Widen::widen(i)
    }

    pub(crate) fn touch(&mut self, sender: AccountKey, recipient: AccountKey) -> (usize, usize) {
        // One submission can contain a run of payments from the same sender.
        let from = match self.previous_sender {
            Some(i) if self.keys[i] == sender => i,
            _ => self.index(sender),
        };
        self.previous_sender = Some(from);
        (from, self.index(recipient))
    }

    pub(crate) fn keys(&self) -> &[AccountKey] {
        &self.keys
    }

    pub(crate) fn register(&mut self, reads: Vec<Option<Account>>) {
        // Only the new keys have reads. Earlier rounds keep their remaining budgets.
        assert_eq!(self.accounts.len() + reads.len(), self.keys.len());
        self.budgets.extend(reads.iter().map(|account| {
            Budget {
                remaining: account
                    .as_ref()
                    .map_or(DEFAULT_ACCOUNT_BALANCE, |a| a.balance),
                changed: false,
            }
        }));

        // Reuse the first read buffer, which usually covers the whole block.
        if self.accounts.is_empty() {
            self.accounts = reads;
        } else {
            self.accounts.extend(reads);
        }
    }

    /// Returns the indices of an accepted transfer. A refusal leaves both accounts unchanged.
    pub(crate) fn apply(
        &mut self,
        (from, to): (usize, usize),
        amount: u64,
        key: &KeyUse,
    ) -> Option<(u64, u64)> {
        // Keep credits out of the spending budget, even for a self-transfer.
        let remaining = self.budgets[from].remaining.checked_sub(amount)?;
        let mut sender = self.accounts[from].unwrap_or_default();
        let sender_index = sender.tx_count;
        sender.tx_count = sender_index.checked_add(1)?;
        if !sender.signing.apply(key) {
            return None;
        }

        // A self-transfer uses one history entry and leaves the balance unchanged.
        // Work on copies until every check on both participants has passed.
        let recipient_index = if from == to {
            sender_index
        } else {
            sender.balance = sender.balance.checked_sub(amount)?;
            let mut recipient = self.accounts[to].unwrap_or_default();
            let index = recipient.tx_count;
            recipient.tx_count = index.checked_add(1)?;
            recipient.balance = recipient.balance.checked_add(amount)?;
            self.accounts[to] = Some(recipient);
            self.budgets[to].changed = true;
            index
        };

        // Debit the budget even when the sender also received the funds.
        self.accounts[from] = Some(sender);
        self.budgets[from] = Budget {
            remaining,
            changed: true,
        };
        Some((sender_index, recipient_index))
    }

    /// Each accepted participant advanced its history count, even if its balance did not change.
    pub(crate) fn slots(self) -> Vec<Slot<Account>> {
        self.accounts
            .into_iter()
            .zip(self.budgets)
            .map(|(account, budget)| {
                if budget.changed {
                    Slot::Put(account.expect("an accepted transfer leaves a stored account"))
                } else {
                    Slot::Keep
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
