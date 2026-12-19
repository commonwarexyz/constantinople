//! A wallet's permanent address is its first generation root.
//!
//! ```text
//!                 generation root
//!                 /             \
//!        payment tree        maintenance key
//!           / ... \                 |
//! slot     0       7          reset to next root
//!          |       |
//!          8      15
//! ```
//!
//! A payment replaces only its own slot. After the initial Merkle opening,
//! account state authenticates the next key directly. A reset replaces all
//! slots at once and cannot move funds.

use crate::{AccountKey, Sealable, SignedTransaction, TRANSACTION_NAMESPACE, Transaction};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, EncodeSize, Error, FixedSize, Read, ReadExt, ReadRangeExt, Write,
};
use commonware_cryptography::{Hasher, Secret, blake3::Digest};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_wots_c::{
    BatchItem, Label, PreparedKey, PublicKey, Signature, WotsCBlake3W256, verify_batch,
};
use commonware_parallel::Strategy;
use commonware_storage::{
    merkle::{Location, Proof, mem::Mem, mmr},
    qmdb,
};
use commonware_utils::{Array, Span};
use core::{
    fmt,
    ops::Deref,
    sync::atomic::{AtomicU64, Ordering},
};

const SCHEME: u8 = 2;
const MAX_HEIGHT: u8 = 3;
pub const SLOT_COUNT: usize = 1 << MAX_HEIGHT;
const STRIDE: u64 = SLOT_COUNT as u64;
const MAINTENANCE: u64 = u64::MAX;
const LAST_PAYMENT: u64 = MAINTENANCE - STRIDE - 1;
type Key = PreparedKey<WotsCBlake3W256>;
type PaymentKey = PublicKey<WotsCBlake3W256>;
type OneTimeSignature = Signature<WotsCBlake3W256>;

/// Scheme byte followed by the wallet's 32-byte payment address.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TransactionPublicKey([u8; 33]);

impl TransactionPublicKey {
    pub fn from_root(root: Digest) -> Self {
        let mut bytes = [SCHEME; Self::SIZE];
        bytes[1..].copy_from_slice(root.as_ref());
        Self(bytes)
    }

    pub fn root(&self) -> Digest {
        Digest(self.0[1..].try_into().expect("fixed-width root"))
    }
}

impl Write for TransactionPublicKey {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.0);
    }
}

impl Read for TransactionPublicKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let bytes = <[u8; Self::SIZE]>::read(buf)?;
        if bytes[0] != SCHEME {
            return Err(Error::Invalid(
                "TransactionPublicKey",
                "unknown wallet scheme",
            ));
        }
        Ok(Self(bytes))
    }
}

impl FixedSize for TransactionPublicKey {
    const SIZE: usize = 1 + Digest::SIZE;
}

impl Span for TransactionPublicKey {}
impl Array for TransactionPublicKey {}

impl AsRef<[u8]> for TransactionPublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for TransactionPublicKey {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

impl fmt::Debug for TransactionPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for TransactionPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        commonware_formatting::Hex(&self.0).fmt(f)
    }
}

/// The signed slot position is independent of the payment nonce.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Hash)]
pub struct KeyUse {
    pub generation: u64,
    pub position: u64,
    /// The generation root for an opening or reset, otherwise the label and current public key.
    pub current: [u8; 32],
    /// The label and successor public key for a payment, or the next generation root for a reset.
    pub next: [u8; 32],
}

impl KeyUse {
    pub const fn step(&self) -> u64 {
        self.position / STRIDE
    }

    pub const fn slot(&self) -> usize {
        (self.position % STRIDE) as usize
    }

    pub const fn is_reset(&self) -> bool {
        self.position == MAINTENANCE
    }

    /// The successor authenticates this payment's label. Resets carry a separate label.
    pub(crate) const fn label(&self) -> Label {
        *self
            .next
            .first_chunk()
            .expect("a payment head contains a label")
    }

    pub(crate) fn valid(&self) -> bool {
        (self.position <= LAST_PAYMENT || (self.is_reset() && self.generation != u64::MAX))
            && self.current != [0; 32]
            && self.next != [0; 32]
            && self.current != self.next
            && (self.is_reset()
                || self.step() == 0
                || self.current[..Label::SIZE] == self.next[..Label::SIZE])
    }
}

impl FixedSize for KeyUse {
    const SIZE: usize = 2 * u64::SIZE + 2 * Digest::SIZE;
}

impl Write for KeyUse {
    fn write(&self, buf: &mut impl BufMut) {
        self.generation.write(buf);
        self.position.write(buf);
        self.current.write(buf);
        self.next.write(buf);
    }
}

impl Read for KeyUse {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self {
            generation: u64::read(buf)?,
            position: u64::read(buf)?,
            current: <[u8; 32]>::read(buf)?,
            next: <[u8; 32]>::read(buf)?,
        })
    }
}

fn leaf(label: Label, position: u64, key: &[u8]) -> Digest {
    Blake3::hash(&[
        b"constantinople/wallet/key/v1",
        &label,
        &position.to_be_bytes(),
        key,
    ])
}

fn commitment(seed: &[u8; 32], label: Label, position: u64) -> Digest {
    leaf(
        label,
        position,
        &Key::public_key_only(seed, label, position),
    )
}

fn generation_root(generation: u64, payments: &Digest, maintenance: &Digest) -> Digest {
    Blake3::hash(&[
        b"constantinople/wallet/root/v1",
        &generation.to_be_bytes(),
        payments.as_ref(),
        maintenance.as_ref(),
    ])
}

/// The browser durably reserves a position before calling `sign_reserved`.
/// Native load generators can allocate positions in memory with a fresh seed.
pub struct Wallet {
    master: Secret<[u8; 32]>,
    generation: u64,
    root: Digest,
    maintenance: Digest,
    seed: Secret<[u8; 32]>,
    label: Label,
    tree: Mem<mmr::Family, Digest>,
    public_key: TransactionPublicKey,
    issued: AtomicU64,
    reserved: [AtomicU64; SLOT_COUNT],
}

impl Wallet {
    pub fn new(master: [u8; 32], height: u8) -> Option<Self> {
        Self::build(master, height, 0, None)
    }

    /// Recovery uses the permanent address and the certified generation.
    pub fn restore(master: [u8; 32], generation: u64) -> Option<Self> {
        let initial = Self::new(master, MAX_HEIGHT)?;
        if generation == 0 {
            return Some(initial);
        }
        Self::build(master, MAX_HEIGHT, generation, Some(initial.public_key))
    }

    fn build(
        master: [u8; 32],
        height: u8,
        generation: u64,
        address: Option<TransactionPublicKey>,
    ) -> Option<Self> {
        if height > MAX_HEIGHT {
            return None;
        }

        // Positions may repeat only under independently derived signing seeds.
        let seed = Blake3::hash(&[
            b"constantinople/wallet/w256/v2",
            &[height],
            &generation.to_be_bytes(),
            &master,
        ])
        .0;
        let label = *Blake3::hash(&[b"constantinople/wallet/label", &seed])
            .first_chunk()
            .expect("digest contains a label");
        let hasher = qmdb::hasher::<Blake3>();
        let mut tree = Mem::new();
        let mut batch = tree.new_batch();
        for position in 0..1u64 << height {
            batch = batch.add(&hasher, &commitment(&seed, label, position));
        }
        tree.apply_batch(&batch.merkleize(&tree, &hasher)).ok()?;

        // The maintenance key is outside the payment tree.
        let maintenance = commitment(&seed, label, MAINTENANCE);
        let root = generation_root(generation, &tree.root(&hasher, 0).ok()?, &maintenance);
        Some(Self {
            master: Secret::new(master),
            generation,
            root,
            maintenance,
            seed: Secret::new(seed),
            label,
            tree,
            public_key: address.unwrap_or_else(|| TransactionPublicKey::from_root(root)),
            issued: AtomicU64::new(0),
            reserved: Default::default(),
        })
    }

    pub fn public_key(&self) -> TransactionPublicKey {
        self.public_key.clone()
    }

    /// Slots for which this wallet instance has never reserved a key.
    pub fn fresh_slots(&self) -> u32 {
        self.reserved[..self.tree.leaves().as_u64() as usize]
            .iter()
            .filter(|step| step.load(Ordering::Relaxed) == 0)
            .count() as u32
    }

    pub const fn root(&self) -> Digest {
        self.root
    }

    pub fn commitment(&self, position: u64) -> Option<[u8; 32]> {
        if position == MAINTENANCE || position % STRIDE >= self.tree.leaves().as_u64() {
            return None;
        }
        Some(self.seed.expose(|seed| {
            if position < STRIDE {
                return commitment(seed, self.label, position).0;
            }
            let key = Key::public_key_only(seed, self.label, position);
            let mut head = [0; 32];
            head[..Label::SIZE].copy_from_slice(&self.label);
            head[Label::SIZE..].copy_from_slice(&key);
            head
        }))
    }

    pub(crate) fn sign<H: Hasher>(
        &self,
        tx: Transaction<H::Digest>,
        namespace: &[u8],
        hasher: &mut H,
    ) -> Option<SignedTransaction<H>> {
        if tx.sender()? != &self.public_key || tx.value == 0 {
            return None;
        }

        // Distribute a native sender's requests over all its slots.
        let width = self.tree.leaves().as_u64();
        let n = self
            .issued
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?;
        let slot = n % width;
        let step = self.reserved[slot as usize]
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?;
        let position = step.checked_mul(STRIDE)?.checked_add(slot)?;
        self.spend(position, tx, namespace, hasher)
    }

    /// A durable reservation may skip positions already used by another tab.
    pub fn sign_reserved(
        &self,
        position: u64,
        to: AccountKey,
        value: core::num::NonZeroU64,
        nonce: u64,
    ) -> Option<SignedTransaction<Blake3>> {
        let slot = position % STRIDE;
        if position > LAST_PAYMENT || slot >= self.tree.leaves().as_u64() {
            return None;
        }
        let step = position / STRIDE;
        if self.reserved[slot as usize].fetch_max(step + 1, Ordering::Relaxed) > step {
            return None;
        }
        let tx = Transaction::payment(self.public_key(), to, value, nonce);
        self.spend(position, tx, TRANSACTION_NAMESPACE, &mut Blake3::default())
    }

    /// The maintenance key has exactly one message, independent of outstanding payments.
    pub fn reset(&self) -> Option<SignedTransaction<Blake3>> {
        let generation = self.generation.checked_add(1)?;
        let height = self.tree.leaves().as_u64().ilog2() as u8;
        let next = self
            .master
            .expose(|master| Self::build(*master, height, generation, Some(self.public_key())))?;
        let mut tx = Transaction::reset(self.public_key());
        tx.key = KeyUse {
            generation: self.generation,
            position: MAINTENANCE,
            current: self.root.0,
            next: next.root.0,
        };
        let payments = self.tree.root(&qmdb::hasher::<Blake3>(), 0).ok()?;
        Some(self.seal(
            tx,
            vec![payments],
            TRANSACTION_NAMESPACE,
            &mut Blake3::default(),
        ))
    }

    fn spend<H: Hasher>(
        &self,
        position: u64,
        mut tx: Transaction<H::Digest>,
        namespace: &[u8],
        hasher: &mut H,
    ) -> Option<SignedTransaction<H>> {
        // The first payment proves membership under the active generation root.
        let next = self.commitment(position.checked_add(STRIDE)?)?;
        let mut siblings = Vec::new();
        let current = if position < STRIDE {
            siblings = self
                .tree
                .proof(&qmdb::hasher::<Blake3>(), Location::new(position), 0)
                .ok()?
                .digests;
            siblings.push(self.maintenance);
            self.root.0
        } else {
            self.commitment(position)?
        };
        tx.key = KeyUse {
            generation: self.generation,
            position,
            current,
            next,
        };
        Some(self.seal(tx, siblings, namespace, hasher))
    }

    fn seal<H: Hasher>(
        &self,
        tx: Transaction<H::Digest>,
        siblings: Vec<Digest>,
        namespace: &[u8],
        hasher: &mut H,
    ) -> SignedTransaction<H> {
        let tx = tx.seal(hasher);
        let signature = self.seed.expose(|seed| {
            Key::sign_stateless(
                seed,
                self.label,
                tx.key.position,
                namespace,
                tx.seal().as_ref(),
            )
        });
        let maintenance_label = tx.key.is_reset().then_some(self.label);
        SignedTransaction::new_unchecked(
            tx,
            TransactionSignature {
                maintenance_label,
                signature,
                siblings,
            },
        )
    }
}

/// A WOTS+C signature and the opening required by this signing position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionSignature {
    // A payment carries the label in its signed successor. A reset carries two roots.
    maintenance_label: Option<Label>,
    signature: OneTimeSignature,
    siblings: Vec<Digest>,
}

impl TransactionSignature {
    pub const MIN_SIZE: usize = OneTimeSignature::SIZE + 1;
    pub const MAX_SIZE: usize = Self::MIN_SIZE + (MAX_HEIGHT as usize + 1) * Digest::SIZE;

    pub(crate) fn matches<D: commonware_cryptography::Digest>(&self, tx: &Transaction<D>) -> bool {
        if !tx.valid_action()
            || !tx.key.valid()
            || self.maintenance_label.is_some() != tx.key.is_reset()
        {
            return false;
        }
        if tx.key.is_reset() {
            self.siblings.len() == 1
        } else if tx.key.step() == 0 {
            !self.siblings.is_empty() && tx.key.slot() < 1 << (self.siblings.len() - 1)
        } else {
            self.siblings.is_empty()
        }
    }

    fn opening(&self, key: KeyUse, label: Label, public_key: &[u8]) -> Option<Digest> {
        let head = leaf(label, key.position, public_key);
        if key.is_reset() {
            return Some(generation_root(
                key.generation,
                self.siblings.first()?,
                &head,
            ));
        }

        // The last sibling pairs the reconstructed payment tree with its maintenance key.
        let (maintenance, path) = self.siblings.split_last()?;
        let proof = Proof::<mmr::Family, _> {
            leaves: Location::new(1 << path.len()),
            inactive_peaks: 0,
            digests: path.to_vec(),
        };
        let payments = proof
            .reconstruct_root(
                &qmdb::hasher::<Blake3>(),
                Location::new(key.position),
                [head],
            )
            .ok()?;
        Some(generation_root(key.generation, &payments, maintenance))
    }
}

impl<H: Hasher> SignedTransaction<H> {
    fn check_signer(&self) -> bool {
        let tx = self.value();
        let sig = self.signature();
        let Some(sender) = tx.sender() else {
            return false;
        };
        if !sig.matches(tx) {
            return false;
        }

        // The initial root comes from the address, including for an unwritten account.
        if tx.key.generation == 0
            && (tx.key.step() == 0 || tx.key.is_reset())
            && tx.key.current != sender.root().0
        {
            return false;
        }
        true
    }

    /// Verify the opening. Settlement checks it against the current generation and slot.
    pub fn verify_signature(&self, namespace: &[u8]) -> bool {
        if !self.check_signer() {
            return false;
        }

        // Recover the key at this signing position.
        let tx = self.value();
        let sig = self.signature();
        let label = sig.maintenance_label.unwrap_or_else(|| tx.key.label());
        let Some(public_key) = sig.signature.recover_public_key(
            label,
            tx.key.position,
            namespace,
            self.message_digest().as_ref(),
        ) else {
            return false;
        };

        // An advanced slot names the key directly. An opening authenticates it under the root.
        if !tx.key.is_reset() && tx.key.step() != 0 {
            return tx.key.current[Label::SIZE..] == *public_key;
        }
        sig.opening(tx.key, label, &public_key)
            .is_some_and(|root| root.0 == tx.key.current)
    }
}

impl Write for TransactionSignature {
    fn write(&self, buf: &mut impl BufMut) {
        if let Some(label) = self.maintenance_label {
            label.write(buf);
        }
        self.signature.write(buf);
        self.siblings.write(buf);
    }
}

impl EncodeSize for TransactionSignature {
    fn encode_size(&self) -> usize {
        Self::MIN_SIZE
            + self.siblings.len() * Digest::SIZE
            + usize::from(self.maintenance_label.is_some()) * Label::SIZE
    }
}

impl Read for TransactionSignature {
    type Cfg = bool;

    fn read_cfg(buf: &mut impl Buf, reset: &bool) -> Result<Self, Error> {
        let path = if *reset {
            1..=1
        } else {
            0..=usize::from(MAX_HEIGHT) + 1
        };
        Ok(Self {
            maintenance_label: reset.then(|| Label::read(buf)).transpose()?,
            signature: OneTimeSignature::read(buf)?,
            siblings: Vec::<Digest>::read_range(buf, path)?,
        })
    }
}

pub(crate) fn verify_signatures<T: Sync, H: Hasher>(
    namespace: &[u8],
    transactions: &[T],
    get: impl Fn(&T) -> Option<&SignedTransaction<H>> + Sync + Send,
    strategy: &impl Strategy,
) -> bool {
    // Openings recover a key from the signature and authenticate it against the root.
    // For an advanced slot the signed body already names the key, so independent signatures
    // can share a batch of hash chains.
    let verify = |chunk: &[T]| {
        let mut payments = Vec::with_capacity(chunk.len());
        for item in chunk {
            let Some(tx) = get(item) else {
                return false;
            };
            let key = &tx.value().key;
            if key.is_reset() || key.step() == 0 {
                if !tx.verify_signature(namespace) {
                    return false;
                }
                continue;
            }
            if !tx.check_signer() {
                return false;
            }
            let public_key = PaymentKey::decode(Copying(&key.current[Label::SIZE..]))
                .expect("a slot holds one fixed-size public key");
            payments.push((tx, public_key));
        }

        // Verify the remaining signatures with their own counters, labels and sealed messages.
        let items: Vec<_> = payments
            .iter()
            .map(|(tx, public_key)| {
                let key = &tx.value().key;
                BatchItem {
                    public_key,
                    label: key.label(),
                    counter: key.position,
                    namespace,
                    message: tx.message_digest().as_ref(),
                    signature: &tx.signature().signature,
                }
            })
            .collect();
        verify_batch(&items).into_iter().all(|valid| valid)
    };

    // Limit temporary chain storage even when the whole input runs on one worker.
    strategy.run_batches(
        transactions.len(),
        commonware_utils::NZUsize!(16),
        1,
        |batches| {
            batches
                .map_collect_vec(
                    |ranges| ranges,
                    |range| transactions[range].chunks(128).all(verify),
                )
                .into_iter()
                .all(|valid| valid)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LazySignedTransaction, verify_transaction_batch, verify_transactions};
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_parallel::Sequential;
    use core::num::NonZeroU64;

    #[test]
    fn reset_signature_requires_one_sibling() {
        let wallet = Wallet::new([11; 32], MAX_HEIGHT).unwrap();
        let reset = wallet.reset().unwrap();
        let signature = reset.signature();
        assert_eq!(
            TransactionSignature::decode_cfg(signature.encode(), &true).unwrap(),
            *signature
        );

        // The maintenance key authenticates just the payment root. A full
        // payment path beside its label would exceed the signature budget.
        for count in [0, 2, usize::from(MAX_HEIGHT) + 1] {
            let mut malformed = signature.clone();
            malformed.siblings.resize(count, Digest([0; 32]));
            assert!(TransactionSignature::decode_cfg(malformed.encode(), &true).is_err());
        }
    }

    #[test]
    fn mixed_batches_authenticate_every_opening_and_slot() {
        let wallet = Wallet::new([4; 32], MAX_HEIGHT).unwrap();
        let to = AccountKey::from([8; 32]);
        let mut payments: Vec<_> = (0..130)
            .map(|i| wallet.sign_reserved(i, to, NonZeroU64::MIN, i).unwrap())
            .collect();
        payments.push(wallet.reset().unwrap());

        // The same batch passes admission and block verification across a chunk boundary.
        let verify = |batch: &[SignedTransaction<Blake3>], valid| {
            let lazy: Vec<_> = batch
                .iter()
                .map(|tx| LazySignedTransaction::new(tx.clone()))
                .collect();
            assert_eq!(
                verify_transactions(TRANSACTION_NAMESPACE, batch, &Sequential),
                valid
            );
            assert_eq!(
                verify_transaction_batch(TRANSACTION_NAMESPACE, &lazy, &Sequential),
                valid
            );
        };
        verify(&payments, true);
        assert_eq!(payments[0].encode_size(), 562);
        assert_eq!(payments[8].encode_size(), 434);
        assert_eq!(payments[130].encode_size(), 482);

        // Preserve the framing and key position while corrupting one witness at a time.
        for i in [0, 8, 127, 128, 129, 130] {
            let mut bytes = payments[i].encode().to_vec();
            let last = bytes.len() - 2;
            bytes[last] ^= 1;
            let bad = SignedTransaction::<Blake3>::decode(bytes).unwrap();
            assert!(!bad.verify_signature(TRANSACTION_NAMESPACE));
            let good = std::mem::replace(&mut payments[i], bad);
            verify(&payments, false);
            payments[i] = good;
        }
    }

    #[test]
    fn independent_reservations_and_deterministic_reset() {
        let seed = [7; 32];
        let wallet = Wallet::new(seed, MAX_HEIGHT).unwrap();
        let pay = |position| {
            wallet.sign_reserved(position, AccountKey::from([8; 32]), NonZeroU64::MIN, 7)
        };

        // One slot can advance without waiting for any sibling.
        let first = pay(7).unwrap();
        let next = pay(15).unwrap();
        assert_eq!(wallet.fresh_slots(), 7);
        assert_eq!(first.value().key.next, next.value().key.current);
        assert_eq!(first.encode_size() - next.encode_size(), 4 * Digest::SIZE);
        assert!(pay(0).is_some());
        assert_eq!(wallet.fresh_slots(), 6);
        for position in [0, 7, 15, LAST_PAYMENT + 1, u64::MAX] {
            assert!(pay(position).is_none());
        }

        // Recovery never signs a second payment, even if every slot is in doubt.
        let reset = Wallet::restore(seed, 0).unwrap().reset().unwrap();
        assert_eq!(reset.encode(), wallet.reset().unwrap().encode());
        assert_eq!(
            reset.value().recipient(),
            AccountKey::from_public_key(&wallet.public_key())
        );
        assert!(reset.verify_signature(TRANSACTION_NAMESPACE));
        let new = Wallet::restore(seed, 1).unwrap();
        assert_eq!(new.public_key(), wallet.public_key());
        assert_eq!(new.root().0, reset.value().key.next);
        assert_ne!(new.root(), wallet.root());
        assert!(Wallet::restore(seed, u64::MAX).unwrap().reset().is_none());
    }

    #[test]
    fn authenticates_sender_slot_next_key_and_both_openings() {
        let wallet = Wallet::new([8; 32], MAX_HEIGHT).unwrap();
        for position in [2, 10] {
            let payment = wallet
                .sign_reserved(position, AccountKey::from([3; 32]), NonZeroU64::MIN, 7)
                .unwrap();
            let encoded = payment.encode();
            assert!(payment.verify_signature(TRANSACTION_NAMESPACE));
            assert!(!payment.verify_signature(b"other"));
            assert_eq!(
                SignedTransaction::<Blake3>::decode(encoded.clone()).unwrap(),
                payment
            );

            // Both heads are signed. The successor starts with the generation label.
            let body = Transaction::<Digest>::SIZE;
            let next = body - Digest::SIZE;
            let current = next - Digest::SIZE;
            for byte in [
                1,
                33,
                65,
                73,
                88,
                89,
                current,
                current + Label::SIZE,
                next,
                body - 1,
                body,
                body + OneTimeSignature::SIZE - 1,
                body + OneTimeSignature::SIZE,
                encoded.len() - 1,
            ] {
                let mut changed = encoded.to_vec();
                changed[byte] ^= 1;
                assert!(
                    !SignedTransaction::<Blake3>::decode(changed)
                        .is_ok_and(|tx| tx.verify_signature(TRANSACTION_NAMESPACE))
                );
            }

            // The maintenance key cannot authorize a payment.
            let reset = wallet.reset().unwrap();
            let forged = SignedTransaction::new_unchecked(
                payment.inner().clone(),
                reset.signature().clone(),
            );
            assert!(!forged.verify_signature(TRANSACTION_NAMESPACE));
            let mut proof = payment.signature().clone();
            proof.siblings.push(Digest([0; 32]));
            assert!(
                SignedTransaction::<Blake3>::decode(
                    SignedTransaction::new_unchecked(payment.into_inner(), proof).encode()
                )
                .is_err()
            );
        }
    }
}
