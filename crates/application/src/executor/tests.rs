//! Settlement rules exercised through `commonware_glue::transfers`, plus randomized comparisons
//! against a direct model of the rules.

use super::{PreparedTransfer, Selection as Proposal, account_slots, starting_accounts};
use commonware_codec::FixedSize as _;
use commonware_glue::transfers::{Plan, Selection};
use commonware_parallel::{Rayon, Sequential, Strategy, rayon::ThreadPoolBuilder};
use commonware_storage::qmdb::any::batch::Slot;
use commonware_utils::TestRng;
use constantinople_primitives::{
    Account, AccountKey, DEFAULT_ACCOUNT_BALANCE, SLOT_COUNT, SigningState, SlotHead,
    fixtures::key_use,
};
use rand::RngExt as _;
use std::{collections::BTreeMap, num::NonZeroUsize};

/// Block-start accounts by key. An absent key holds the default account.
type State = BTreeMap<AccountKey, Account>;

/// Settled slots by key, sorted by key.
type Settled = Vec<(AccountKey, Slot<Account>)>;

fn key(index: u8) -> AccountKey {
    AccountKey::from([index; AccountKey::SIZE])
}

fn account(balance: u64, used: u64, tx_count: u64) -> Account {
    let mut signing = SigningState::INITIAL;
    for (i, head) in signing.slots.iter_mut().enumerate() {
        let step = used.saturating_sub(i as u64).div_ceil(SLOT_COUNT as u64);
        let key = key_use(step * SLOT_COUNT as u64 + i as u64);
        *head = SlotHead {
            step: step.try_into().unwrap(),
            public_key: key.current,
        };
    }
    Account {
        signing,
        balance,
        tx_count,
    }
}

fn transfer(
    sender: AccountKey,
    recipient: AccountKey,
    value: u64,
    position: u64,
) -> PreparedTransfer {
    PreparedTransfer {
        key: key_use(position),
        sender,
        recipient,
        value,
    }
}

fn sorted(keys: &[AccountKey], slots: Vec<Slot<Account>>) -> Settled {
    let mut settled: Settled = keys.iter().copied().zip(slots).collect();
    settled.sort_unstable_by_key(|(key, _)| *key);
    settled
}

/// Settles `transfers` as one body, as a verifier does, with a plan keyed by `seed`.
fn verify(
    state: &State,
    transfers: &[PreparedTransfer],
    seed: u64,
    strategy: &impl Strategy,
) -> Option<Settled> {
    let plan = Plan::with_seed(transfers, seed, strategy).ok()?;
    let reads = plan
        .keys()
        .iter()
        .map(|key| state.get(key).copied())
        .collect();
    let slots = plan.settle(&starting_accounts(reads), strategy).ok()?;
    Some(sorted(plan.keys(), account_slots(slots)))
}

/// Selects with the generic transfer implementation as a reference for the proposer.
fn select(state: &State, rounds: &[Vec<PreparedTransfer>], seed: u64) -> (Vec<Vec<bool>>, Settled) {
    let mut selection = Selection::with_seed(seed);
    let mut accepted = Vec::with_capacity(rounds.len());

    // Each round registers the starting accounts of its newly touched keys before it applies.
    for round in rounds {
        let touched = selection.touch(round);
        let reads = selection.keys()[touched]
            .iter()
            .map(|key| state.get(key).copied())
            .collect();
        selection.register(starting_accounts(reads));
        accepted.push(selection.apply(round));
    }

    // Settle every touched key and sort by key to compare with other routes.
    let keys = selection.keys().to_vec();
    let slots = account_slots(selection.settle(&Sequential));
    let expected = (accepted, sorted(&keys, slots));
    assert_eq!(proposal(state, rounds), expected);
    expected
}

/// Track the next history index per account independently of the selection.
fn proposal(state: &State, rounds: &[Vec<PreparedTransfer>]) -> (Vec<Vec<bool>>, Settled) {
    let mut selection = Proposal::default();
    let mut accepted = Vec::new();
    let mut counts = BTreeMap::new();
    for round in rounds {
        // Read a key only on the first round that uses it.
        let first = selection.keys().len();
        let positions = round
            .iter()
            .map(|t| selection.touch(t.sender, t.recipient))
            .collect::<Vec<_>>();
        let reads = selection.keys()[first..]
            .iter()
            .map(|k| state.get(k).copied())
            .collect();
        selection.register(reads);

        // Each distinct participant advances once, including a self-transfer.
        let mut flags = Vec::new();
        for (t, (from, to)) in round.iter().zip(positions) {
            let decision = selection.apply((from, to), t.value, &t.key);
            if let Some((sender, recipient)) = decision {
                let mut next = |key| {
                    let count = counts
                        .entry(key)
                        .or_insert_with(|| state.get(&key).map_or(0, |a| a.tx_count));
                    let index = *count;
                    *count += 1;
                    index
                };
                assert_eq!(sender, next(t.sender));
                assert_eq!(
                    recipient,
                    if from == to {
                        sender
                    } else {
                        next(t.recipient)
                    }
                );
            }
            flags.push(decision.is_some());
        }
        accepted.push(flags);
    }

    // Compare the settled slots by key across different read orders.
    let keys = selection.keys().to_vec();
    (accepted, sorted(&keys, selection.slots()))
}

/// The transfers of `rounds` that `accepted` marks, in block order.
fn survivors(rounds: &[Vec<PreparedTransfer>], accepted: &[Vec<bool>]) -> Vec<PreparedTransfer> {
    rounds
        .iter()
        .flatten()
        .zip(accepted.iter().flatten())
        .filter(|(_, accepted)| **accepted)
        .map(|(transfer, _)| transfer.clone())
        .collect()
}

/// The slots that change state.
fn written(settled: &Settled) -> Settled {
    settled
        .iter()
        .filter(|(_, slot)| !matches!(slot, Slot::Keep))
        .cloned()
        .collect()
}

/// The slot settlement writes for a key that starts as `read` and ends as `settled`.
fn expected_slot(read: Option<Account>, settled: Account) -> Slot<Account> {
    if settled == read.unwrap_or_default() {
        Slot::Keep
    } else if settled == Account::default() {
        Slot::Delete
    } else {
        Slot::Put(settled)
    }
}

/// One key's progress through a body in the model.
#[derive(Clone, Copy)]
struct Entry {
    start: Account,
    signing: SigningState,
    tx_count: u64,
    debits: u64,
    credits: u64,
}

impl Entry {
    fn settled(&self) -> Option<Account> {
        Some(Account {
            signing: self.signing,
            balance: self
                .start
                .balance
                .checked_sub(self.debits)?
                .checked_add(self.credits)?,
            tx_count: self.tx_count,
        })
    }
}

/// A direct model of the settlement rules, applying transfers one at a time.
struct Model<'a> {
    state: &'a State,
    entries: BTreeMap<AccountKey, Entry>,
}

impl<'a> Model<'a> {
    const fn new(state: &'a State) -> Self {
        Self {
            state,
            entries: BTreeMap::new(),
        }
    }

    fn entry(&self, key: &AccountKey) -> Entry {
        self.entries.get(key).copied().unwrap_or_else(|| {
            let start = self.state.get(key).copied().unwrap_or_default();
            Entry {
                start,
                signing: start.signing,
                tx_count: start.tx_count,
                debits: 0,
                credits: 0,
            }
        })
    }

    /// The model advances only the selected slot and rejects stale or skipped steps.
    fn step(&self, transfer: &PreparedTransfer) -> Option<Vec<(AccountKey, Entry)>> {
        let mut sender = self.entry(&transfer.sender);
        let key = &transfer.key;
        let head = &mut sender.signing.slots[key.position as usize % SLOT_COUNT];
        if key.position / SLOT_COUNT as u64 != u64::from(head.step)
            || head.public_key != key.current
        {
            return None;
        }
        head.step = head.step.checked_add(1)?;
        head.public_key = key.successor()?;
        sender.tx_count = sender.tx_count.checked_add(1)?;
        sender.debits = sender.debits.checked_add(transfer.value)?;

        // A self-transfer credits the same entry, and any other transfer credits its recipient.
        if transfer.sender == transfer.recipient {
            sender.credits = sender.credits.checked_add(transfer.value)?;
            return Some(vec![(transfer.sender, sender)]);
        }
        let mut recipient = self.entry(&transfer.recipient);
        recipient.tx_count = recipient.tx_count.checked_add(1)?;
        recipient.credits = recipient.credits.checked_add(transfer.value)?;
        Some(vec![
            (transfer.sender, sender),
            (transfer.recipient, recipient),
        ])
    }

    /// The slot of every key touched so far, or `None` if any cannot settle.
    fn settled(&self) -> Option<Settled> {
        self.entries
            .iter()
            .map(|(key, entry)| {
                let read = self.state.get(key).copied();
                Some((*key, expected_slot(read, entry.settled()?)))
            })
            .collect()
    }

    /// Settles `transfers` as one body: every transfer must apply, and every key must settle once
    /// all of them have.
    fn verify(state: &State, transfers: &[PreparedTransfer]) -> Option<Settled> {
        let mut model = Model::new(state);
        for transfer in transfers {
            let entries = model.step(transfer)?;
            model.entries.extend(entries);
        }
        model.settled()
    }

    /// Accepts each transfer that applies and leaves every key it touches able to settle.
    fn select(state: &State, rounds: &[Vec<PreparedTransfer>]) -> (Vec<Vec<bool>>, Settled) {
        let mut model = Model::new(state);
        let mut touched = Vec::new();
        let mut accepted = Vec::with_capacity(rounds.len());

        // Accept a transfer only if it applies and every key it changes can still settle. A
        // dropped transfer leaves no entry behind.
        for round in rounds {
            let mut flags = Vec::with_capacity(round.len());
            for transfer in round {
                touched.extend([transfer.sender, transfer.recipient]);
                let entries = model
                    .step(transfer)
                    .filter(|entries| entries.iter().all(|(_, entry)| entry.settled().is_some()));
                flags.push(entries.is_some());
                model.entries.extend(entries.into_iter().flatten());
            }
            accepted.push(flags);
        }

        // Every touched key gets a slot, and a key no accepted transfer changed keeps its account.
        let mut settled = model.settled().expect("accepted transfers must settle");
        for key in touched {
            if !model.entries.contains_key(&key) {
                settled.push((key, Slot::Keep));
            }
        }
        settled.sort_unstable_by_key(|(key, _)| *key);
        settled.dedup_by_key(|(key, _)| *key);
        (accepted, settled)
    }
}

#[test]
fn slots_advance_independently_and_reset_retires_pending_payments() {
    use constantinople_primitives::{TRANSACTION_NAMESPACE, Wallet};
    use std::num::NonZeroU64;

    // Proposers must refuse an early child and a repeated payment across refills.
    let wallet = Wallet::new([3; 32]);
    let sender = wallet.public_key();
    let payment = |wallet: &Wallet, position| {
        let tx = wallet
            .sign_reserved(position, key(2), NonZeroU64::MIN)
            .unwrap();
        assert!(tx.verify_signature(TRANSACTION_NAMESPACE));
        super::prepare_transfer(&tx)
    };
    let first = payment(&wallet, 0);
    let independent = payment(&wallet, 1);
    let next = payment(&wallet, 8);
    let empty = State::new();
    let rounds = [
        vec![next.clone(), independent.clone(), first.clone()],
        vec![first.clone(), next.clone()],
    ];
    let (accepted, settled) = select(&empty, &rounds, 42);
    assert_eq!(accepted, [vec![false, true, true], vec![false, true]]);
    assert_eq!(
        Some(settled),
        verify(&empty, &survivors(&rounds, &accepted), 42, &Sequential)
    );
    assert!(verify(&empty, &[first.clone(), first.clone()], 42, &Sequential).is_none());

    // Both an advanced slot and a late opening must match the installed label and key.
    for transfer in [&next, &independent] {
        let mut relabeled = transfer.clone();
        relabeled.key.label[0] ^= 1;
        assert!(verify(&empty, &[first.clone(), relabeled], 42, &Sequential).is_none());
        let mut wrong = transfer.clone();
        wrong.key.current[0] ^= 1;
        assert!(verify(&empty, &[first.clone(), wrong], 42, &Sequential).is_none());
    }

    // A payment before recovery still counts. The reset moves no funds and retires every slot.
    let reset = super::prepare_transfer(&wallet.reset().unwrap());
    assert_eq!(reset.sender, reset.recipient);
    let settled = verify(&empty, &[first.clone(), reset.clone()], 42, &Sequential).unwrap();
    let state = settled
        .into_iter()
        .filter_map(|(key, slot)| match slot {
            Slot::Put(account) => Some((key, account)),
            _ => None,
        })
        .collect::<State>();
    let account = state[&sender];
    assert_eq!((account.balance, account.tx_count), (99, 2));
    assert_eq!(account.signing.generation, 1);
    for rejected in [&independent, &first, &next, &reset] {
        assert!(verify(&state, std::slice::from_ref(rejected), 42, &Sequential).is_none());
    }

    // The same address accepts the recovered wallet's first payment, even within the same block.
    let restored = Wallet::restore([3; 32], 1);
    let after = payment(&restored, 0);
    let mut wrong = after.clone();
    wrong.key.current[0] ^= 1;
    assert!(verify(&state, &[wrong], 42, &Sequential).is_none());
    assert!(verify(&state, std::slice::from_ref(&after), 42, &Sequential).is_some());
    assert!(verify(&empty, std::slice::from_ref(&after), 42, &Sequential).is_none());
    assert!(verify(&empty, &[first, reset, after], 42, &Sequential).is_some());
}

#[test]
fn executes_out_of_order_slots() {
    let [sender, recipient] = [key(1), key(2)];
    let state = State::from([(sender, account(10, 0, 0))]);

    // Independent slots apply in any order.
    let body = [
        transfer(sender, recipient, 3, 2),
        transfer(sender, recipient, 4, 0),
        transfer(sender, recipient, 2, 1),
    ];
    let settled = verify(&state, &body, 0, &Sequential).expect("valid body must settle");

    // The sender pays all three values and consumes positions 0 through 2.
    assert_eq!(
        settled,
        [
            (sender, Slot::Put(account(1, 3, 3))),
            (
                recipient,
                Slot::Put(account(DEFAULT_ACCOUNT_BALANCE + 9, 0, 3))
            ),
        ]
    );
}

#[test]
fn one_opening_can_wait_while_seven_slots_advance() {
    let [sender, recipient] = [key(1), key(2)];
    let stride = SLOT_COUNT as u64;
    let rounds = 1024;
    let count = (stride - 1) * rounds + 1;
    let state = State::from([(sender, account(count, 0, 0))]);

    // Hold slot zero while each sibling spends its own chain of keys.
    let body: Vec<_> = (0..rounds)
        .flat_map(|step| (1..stride).map(move |slot| step * stride + slot))
        .chain([0])
        .map(|position| transfer(sender, recipient, 1, position))
        .collect();
    let settled = verify(&state, &body, 0, &Sequential).unwrap();

    // The late opening cannot restore any of its siblings' initial keys.
    let Slot::Put(after) = settled[0].1 else {
        panic!("missing sender update")
    };
    assert_eq!((after.balance, after.tx_count), (0, count));
    for (slot, head) in after.signing.slots.iter().enumerate() {
        let step = if slot == 0 { 1 } else { rounds };
        assert_eq!(u64::from(head.step), step);
        assert_eq!(
            head.public_key,
            key_use(step * stride + slot as u64).current
        );
    }
}

#[test]
fn count_overflow_drops_atomically_across_refills() {
    let [sender, exhausted, last] = [key(1), key(2), key(3)];
    let state = State::from([
        (exhausted, account(100, 0, u64::MAX)),
        (last, account(100, 0, u64::MAX - 1)),
    ]);
    let rounds = vec![
        vec![
            transfer(sender, exhausted, 1, 0),
            transfer(sender, last, 1, 0),
        ],
        vec![
            transfer(sender, last, 1, 1),
            transfer(sender, sender, 1, 1),
            transfer(exhausted, sender, 1, 0),
        ],
    ];
    let (accepted, settled) = select(&state, &rounds, 0);
    assert_eq!(accepted, [vec![false, true], vec![false, true, false]]);
    assert_eq!(
        settled,
        [
            (sender, Slot::Put(account(99, 2, 2))),
            (exhausted, Slot::Keep),
            (last, Slot::Put(account(101, 0, u64::MAX))),
        ]
    );
    assert_eq!(verify(&state, &rounds.concat(), 0, &Sequential), None);
    let body = survivors(&rounds, &accepted);
    assert_eq!(
        written(&verify(&state, &body, 1, &Sequential).unwrap()),
        written(&settled)
    );
}

#[test]
fn self_transfer_consumes_the_last_count_once() {
    let sender = key(1);
    let state = State::from([(sender, account(100, 0, u64::MAX - 1))]);
    let rounds = vec![vec![
        transfer(sender, sender, 1, 0),
        transfer(sender, sender, 1, 1),
    ]];
    let (accepted, settled) = select(&state, &rounds, 0);
    assert_eq!(accepted, [vec![true, false]]);
    assert_eq!(settled, [(sender, Slot::Put(account(100, 1, u64::MAX)))]);
}

#[test]
fn rejects_replayed_and_skipped_positions() {
    let [sender, recipient] = [key(1), key(2)];
    let state = State::from([(sender, account(10, 1, 0))]);

    // The sender has consumed position 0, and each body presents a position its account refuses.
    let far = 2 * SLOT_COUNT as u64;
    for body in [
        // Already consumed before the block.
        vec![transfer(sender, recipient, 1, 0)],
        // Same position twice.
        vec![
            transfer(sender, recipient, 1, 3),
            transfer(sender, recipient, 1, 3),
        ],
        // Slot zero skipped its second payment.
        vec![transfer(sender, recipient, 1, far)],
        // A self-transfer consumes its position too.
        vec![
            transfer(sender, sender, 1, 1),
            transfer(sender, recipient, 1, 1),
        ],
    ] {
        assert_eq!(
            verify(&state, &body, 0, &Sequential),
            None,
            "{body:?} must not settle"
        );
    }
}

#[test]
fn spends_only_block_start_balances() {
    let [payer, middle, sink] = [key(1), key(2), key(3)];
    let state = State::from([(payer, account(10, 0, 0)), (middle, account(0, 1, 0))]);

    // Middle's credit cannot fund its spend in the same block.
    let body = [transfer(payer, middle, 10, 0), transfer(middle, sink, 1, 1)];
    assert_eq!(verify(&state, &body, 0, &Sequential), None);

    // Credits apply after debits, so a pair of accounts can swap value.
    let state = State::from([(payer, account(10, 0, 0)), (middle, account(10, 0, 0))]);
    let body = [transfer(payer, middle, 4, 0), transfer(middle, payer, 3, 0)];
    assert_eq!(
        verify(&state, &body, 0, &Sequential).expect("swap must settle"),
        [
            (payer, Slot::Put(account(9, 1, 2))),
            (middle, Slot::Put(account(11, 1, 2))),
        ]
    );
}

#[test]
fn self_transfers_debit_and_credit_their_sender() {
    let [sender, recipient] = [key(1), key(2)];
    let state = State::from([(sender, account(9, 3, 0))]);

    // Spending the whole balance on a self-transfer leaves it unchanged and consumes the position.
    let body = [transfer(sender, sender, 9, 3)];
    assert_eq!(
        verify(&state, &body, 0, &Sequential).expect("self-transfer must settle"),
        [(sender, Slot::Put(account(9, 4, 1)))]
    );

    // The self-transfer's debit and the send's together fit the starting balance.
    let body = [
        transfer(sender, sender, 4, 3),
        transfer(sender, recipient, 5, 4),
    ];
    assert_eq!(
        verify(&state, &body, 0, &Sequential).expect("body must settle"),
        [
            (sender, Slot::Put(account(4, 5, 2))),
            (
                recipient,
                Slot::Put(account(DEFAULT_ACCOUNT_BALANCE + 5, 0, 1))
            ),
        ]
    );

    // Debits past the starting balance are rejected, and a self-transfer's credit cannot fund them.
    for body in [
        vec![
            transfer(sender, sender, 5, 3),
            transfer(sender, recipient, 5, 4),
        ],
        vec![
            transfer(sender, sender, 9, 3),
            transfer(sender, recipient, 9, 4),
        ],
        vec![transfer(sender, sender, 10, 3)],
    ] {
        assert_eq!(
            verify(&state, &body, 0, &Sequential),
            None,
            "{body:?} must not settle"
        );
    }

    // Selection drops the send that the self-transfer's debit leaves unaffordable.
    let rounds = vec![vec![
        transfer(sender, sender, 5, 3),
        transfer(sender, recipient, 5, 4),
        transfer(sender, recipient, 4, 4),
    ]];
    let (accepted, settled) = select(&state, &rounds, 0);
    assert_eq!(accepted, [vec![true, false, true]]);
    assert_eq!(
        settled,
        [
            (sender, Slot::Put(account(5, 5, 2))),
            (
                recipient,
                Slot::Put(account(DEFAULT_ACCOUNT_BALANCE + 4, 0, 1))
            ),
        ]
    );
}

#[test]
fn rejects_unaffordable_and_overflowing_sums() {
    let [poor, rich, recipient] = [key(1), key(2), key(3)];
    let state = State::from([
        (poor, account(5, 0, 0)),
        (rich, account(u64::MAX, 0, 0)),
        (recipient, account(u64::MAX - 1, 0, 0)),
    ]);
    for body in [
        // A debit past the starting balance.
        vec![transfer(poor, recipient, 6, 0)],
        // Debits that together exceed the starting balance.
        vec![transfer(poor, rich, 3, 0), transfer(poor, rich, 3, 1)],
        // A credit that overflows the recipient.
        vec![transfer(rich, recipient, 2, 0)],
        // Debits that sum past u64::MAX.
        vec![
            transfer(rich, poor, u64::MAX, 0),
            transfer(rich, poor, u64::MAX, 1),
        ],
        // Credits that sum past u64::MAX.
        vec![
            transfer(rich, poor, u64::MAX, 0),
            transfer(recipient, poor, u64::MAX - 1, 0),
        ],
    ] {
        assert_eq!(
            verify(&state, &body, 0, &Sequential),
            None,
            "{body:?} must not settle"
        );
    }

    // A final balance at u64::MAX fits, though a credit arrives before the debit it nets with.
    let body = [transfer(poor, rich, 1, 0), transfer(rich, recipient, 1, 0)];
    assert_eq!(
        verify(&state, &body, 0, &Sequential).expect("body must settle"),
        [
            (poor, Slot::Put(account(4, 1, 1))),
            (rich, Slot::Put(account(u64::MAX, 1, 2))),
            (recipient, Slot::Put(account(u64::MAX, 0, 1))),
        ]
    );
}

#[test]
fn selection_drops_what_cannot_settle() {
    let [alice, bob, carol, rich] = [key(1), key(2), key(3), key(4)];
    let state = State::from([
        (alice, account(50, 1, 0)),
        (bob, account(30, 0, 0)),
        (rich, account(u64::MAX - 10, 0, 0)),
    ]);
    let rounds = vec![
        vec![
            // Stale position.
            transfer(alice, carol, 10, 0),
            // Spends most of Alice's balance.
            transfer(alice, bob, 40, 1),
            // Alice's credit cannot fund Bob.
            transfer(bob, carol, 40, 0),
            // Affordable from Bob's start.
            transfer(bob, carol, 30, 0),
            // Repeats Bob's position.
            transfer(bob, carol, 1, 0),
        ],
        vec![
            // A self-transfer above Alice's start.
            transfer(alice, alice, 60, 2),
            // A self-transfer Alice's start covers, but not with her accepted debit.
            transfer(alice, alice, 20, 2),
            // A self-transfer that fits the rest of Alice's start.
            transfer(alice, alice, 10, 2),
            // Would overflow Rich, who no accepted transfer touches.
            transfer(carol, rich, 20, 0),
            // Carol is read in a later round.
            transfer(carol, alice, 10, 0),
        ],
    ];

    // Selection keeps each transfer that settles with those accepted before it, and Rich, touched
    // only by a dropped transfer, keeps its account.
    let (accepted, settled) = select(&state, &rounds, 0);
    assert_eq!(
        accepted,
        [
            vec![false, true, false, true, false],
            vec![false, false, true, false, true],
        ]
    );
    assert_eq!(
        settled,
        [
            (alice, Slot::Put(account(20, 3, 3))),
            (bob, Slot::Put(account(40, 1, 2))),
            (
                carol,
                Slot::Put(account(DEFAULT_ACCOUNT_BALANCE + 20, 1, 2))
            ),
            (rich, Slot::Keep),
        ]
    );
}

/// In a reachable generation-zero state, an account with no payments still
/// holds at least its starting balance.
fn random_state(rng: &mut TestRng, keys: &[AccountKey], reachable: bool) -> State {
    const BALANCES: [u64; 11] = [
        0,
        1,
        5,
        50,
        DEFAULT_ACCOUNT_BALANCE - 1,
        DEFAULT_ACCOUNT_BALANCE,
        DEFAULT_ACCOUNT_BALANCE + 1,
        1_000,
        u64::MAX / 2,
        u64::MAX - 5,
        u64::MAX,
    ];
    const BASES: [u64; 6] = [0, 0, 1, 2, 1_000, u32::MAX as u64 * SLOT_COUNT as u64 - 1];
    let mut state = State::new();
    for key in keys {
        // Leave about a quarter of the keys absent.
        if rng.random_range(0..4) == 0 {
            continue;
        }

        // Include states near exhaustion while keeping reachable counts consistent.
        let used = BASES[rng.random_range(0..BASES.len())];
        let mut account = account(
            BALANCES[rng.random_range(0..BALANCES.len())],
            used,
            if reachable {
                used + rng.random_range(1..=100)
            } else {
                [0, 1, u64::MAX - 1, u64::MAX][rng.random_range(0..4)]
            },
        );
        if reachable && used == 0 {
            account.balance = account.balance.max(DEFAULT_ACCOUNT_BALANCE);
        }
        state.insert(*key, account);
    }
    state
}

/// Generate round-robin payments mixed with stale, skipped and repeated positions.
/// A fifth of the transfers are self-transfers.
fn random_body(
    rng: &mut TestRng,
    state: &State,
    senders: &[AccountKey],
    recipients: &[AccountKey],
    len: usize,
    noise: f64,
) -> Vec<PreparedTransfer> {
    const VALUES: [u64; 10] = [
        1,
        2,
        3,
        10,
        49,
        50,
        100,
        u64::MAX / 2,
        u64::MAX - 1,
        u64::MAX,
    ];

    // Track each sender's next sequential position and every position drawn, for repeats.
    let mut next: BTreeMap<AccountKey, u64> = BTreeMap::new();
    let mut used: Vec<(AccountKey, u64)> = Vec::new();
    (0..len)
        .map(|_| {
            let sender = senders[rng.random_range(0..senders.len())];
            let recipient = if rng.random_range(0..5) == 0 {
                sender
            } else {
                recipients[rng.random_range(0..recipients.len())]
            };

            // Adversarial transfers draw extreme values and one of six position kinds, and the rest
            // take small values and the sender's next sequential position.
            let base = state.get(&sender).map_or(0, |account| {
                account
                    .signing
                    .slots
                    .iter()
                    .map(|head| u64::from(head.step))
                    .sum::<u64>()
            });
            let sequential = next.entry(sender).or_insert(base);
            let (value, position) = if rng.random_bool(noise) {
                let value = VALUES[rng.random_range(0..VALUES.len())];
                let position = match rng.random_range(0..6) {
                    0 => base.saturating_sub(1),
                    1 => base.saturating_add(rng.random_range(1..=SLOT_COUNT as u64)),
                    2 => base.saturating_add(SLOT_COUNT as u64 + rng.random_range(1..=3)),
                    3 => used
                        .iter()
                        .rev()
                        .find(|(key, _)| *key == sender)
                        .map_or(base, |(_, position)| *position),
                    4 => u64::MAX,
                    _ => *sequential,
                };
                (value, position)
            } else {
                let position = *sequential;
                *sequential = sequential.saturating_add(1);
                (rng.random_range(1..=10), position)
            };
            used.push((sender, position));

            transfer(sender, recipient, value, position)
        })
        .collect()
}

/// Splits `body` into between one and four rounds of candidates.
fn random_rounds(rng: &mut TestRng, body: &[PreparedTransfer]) -> Vec<Vec<PreparedTransfer>> {
    let mut rounds = Vec::new();
    let mut rest = body;
    for _ in 0..rng.random_range(0..4) {
        let (round, tail) = rest.split_at(rng.random_range(0..=rest.len()));
        rounds.push(round.to_vec());
        rest = tail;
    }
    rounds.push(rest.to_vec());
    rounds
}

/// Draws a small key universe, so transfers contend for the same accounts.
fn random_keys(rng: &mut TestRng) -> Vec<AccountKey> {
    const UNIVERSES: [u8; 7] = [1, 2, 3, 4, 6, 8, 32];
    (1..=UNIVERSES[rng.random_range(0..UNIVERSES.len())])
        .map(key)
        .collect()
}

/// Adversarial fractions of the randomized bodies.
const NOISE: [f64; 4] = [0.0, 0.05, 0.25, 0.75];

/// One randomized small case: a state, whether it is reachable, and a body.
fn random_case(rng: &mut TestRng) -> (State, bool, Vec<PreparedTransfer>) {
    let keys = random_keys(rng);
    let reachable = rng.random_bool(0.75);
    let state = random_state(rng, &keys, reachable);
    let len = rng.random_range(0..=40);
    let noise = NOISE[rng.random_range(0..NOISE.len())];
    let body = random_body(rng, &state, &keys, &keys, len, noise);
    (state, reachable, body)
}

#[test]
fn verification_matches_model() {
    let mut rng = TestRng::new(7);
    let mut settled = 0;
    for case in 0..20_000u64 {
        // Verification must agree with the model under a differently keyed plan per case.
        let (state, reachable, body) = random_case(&mut rng);
        let expected = Model::verify(&state, &body);
        assert_eq!(
            verify(&state, &body, case, &Sequential),
            expected,
            "case {case}: verification must match the model"
        );

        // A body that settles over a reachable state writes every key it changes.
        if let Some(slots) = expected {
            settled += 1;
            if reachable {
                assert!(
                    slots.iter().all(|(_, slot)| matches!(slot, Slot::Put(_))),
                    "case {case}: a reachable body must write every key it changes"
                );
            }
        }
    }

    // Enough bodies settle for the comparison to cover accepted bodies.
    assert!(
        settled > 2_000,
        "more than 2,000 bodies must settle, got {settled}"
    );
}

#[test]
fn selection_matches_model_and_verifies() {
    let mut rng = TestRng::new(8);
    let mut dropped = 0;
    for case in 0..20_000u64 {
        // Selection must accept the same transfers and settle the same slots as the model.
        let (state, _, body) = random_case(&mut rng);
        let rounds = random_rounds(&mut rng, &body);
        let (accepted, settled) = select(&state, &rounds, case);
        assert_eq!(
            (accepted.clone(), settled.clone()),
            Model::select(&state, &rounds),
            "case {case}: selection must match the model"
        );

        // The accepted body settles to the same writes under verification.
        let survivors = survivors(&rounds, &accepted);
        dropped += body.len() - survivors.len();
        let verified =
            verify(&state, &survivors, case, &Sequential).expect("survivors must settle");
        assert_eq!(
            written(&verified),
            written(&settled),
            "case {case}: survivors must settle to the selected writes"
        );
    }

    // Enough candidates drop for the comparison to cover rejections.
    assert!(
        dropped > 20_000,
        "more than 20,000 candidates must drop, got {dropped}"
    );
}

/// Keys enough for plans and settlement to split among workers.
fn many_keys(count: u32) -> Vec<AccountKey> {
    (0..count)
        .map(|index| {
            let mut raw = [0u8; AccountKey::SIZE];
            raw[..4].copy_from_slice(&index.to_le_bytes());
            AccountKey::from(raw)
        })
        .collect()
}

/// A funded state over `keys` whose accounts have consumed varied positions.
fn funded_state(rng: &mut TestRng, keys: &[AccountKey]) -> State {
    keys.iter()
        .map(|key| (*key, account(1_000_000, rng.random_range(0..3), 0)))
        .collect()
}

#[test]
fn parallel_settlement_matches_model() {
    let strategy =
        Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(4).unwrap())).expect("rayon pool");
    let keys = many_keys(40_000);
    let mut rng = TestRng::new(9);
    for (case, noise) in [0.0, 0.0, 0.0001, 0.001].into_iter().enumerate() {
        // Senders are funded, and the remaining recipients start absent.
        let senders = &keys[..rng.random_range(2_000..30_000)];
        let state = funded_state(&mut rng, senders);
        let body = random_body(&mut rng, &state, senders, &keys, 50_000, noise);

        // Verification on the pool matches the model, and only noise-free bodies settle.
        let expected = Model::verify(&state, &body);
        assert_eq!(
            expected.is_some(),
            noise == 0.0,
            "case {case}: a body must settle exactly when it carries no noise"
        );
        assert_eq!(
            verify(&state, &body, case as u64, &strategy),
            expected,
            "case {case}: pool verification must match the model"
        );

        // Selection matches the model, and its survivors verify on the pool.
        let rounds = random_rounds(&mut rng, &body);
        let (accepted, settled) = select(&state, &rounds, case as u64);
        assert_eq!(
            (accepted.clone(), settled),
            Model::select(&state, &rounds),
            "case {case}: selection must match the model"
        );
        let survivors = survivors(&rounds, &accepted);
        let verified = verify(&state, &survivors, case as u64, &strategy);
        assert!(verified.is_some(), "case {case}: survivors must settle");
        assert_eq!(
            verified,
            Model::verify(&state, &survivors),
            "case {case}: survivor verification must match the model"
        );
    }
}
