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
use commonware_codec::{Buf, EncodeSize, Error, FixedSize, Read, ReadExt, ReadRangeExt, Write};
use commonware_cryptography::{Hasher, Secret, blake3::Digest};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_wots_c::{Label, PreparedKey, Signature, WotsCBlake3W16};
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
type Key = PreparedKey<WotsCBlake3W16>;
type OneTimeSignature = Signature<WotsCBlake3W16>;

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
    pub current: [u8; 32],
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

    pub(crate) fn valid(&self) -> bool {
        (self.position <= LAST_PAYMENT || (self.is_reset() && self.generation != u64::MAX))
            && self.current != [0; 32]
            && self.next != [0; 32]
            && self.current != self.next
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
            b"constantinople/wallet/w16/v4",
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

    /// Fresh slots have no dependency on any earlier payment.
    pub fn fresh_slots(&self) -> u32 {
        self.tree
            .leaves()
            .as_u64()
            .saturating_sub(self.issued.load(Ordering::Relaxed)) as u32
    }

    pub const fn root(&self) -> Digest {
        self.root
    }

    pub fn commitment(&self, position: u64) -> Option<[u8; 32]> {
        if position == MAINTENANCE || position % STRIDE >= self.tree.leaves().as_u64() {
            return None;
        }
        Some(
            self.seed
                .expose(|seed| commitment(seed, self.label, position).0),
        )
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
        SignedTransaction::new_unchecked(
            tx,
            TransactionSignature {
                label: self.label,
                signature,
                siblings,
            },
        )
    }
}

/// A WOTS+C signature and the opening required by this signing position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionSignature {
    label: Label,
    signature: OneTimeSignature,
    siblings: Vec<Digest>,
}

impl TransactionSignature {
    pub const MIN_SIZE: usize = Label::SIZE + OneTimeSignature::SIZE + 1;
    pub const MAX_SIZE: usize = Self::MIN_SIZE + (MAX_HEIGHT as usize + 1) * Digest::SIZE;

    pub(crate) fn matches<D: commonware_cryptography::Digest>(&self, tx: &Transaction<D>) -> bool {
        if !tx.valid_action() || !tx.key.valid() {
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

    fn opening(&self, key: KeyUse, public_key: &[u8]) -> Option<Digest> {
        let head = leaf(self.label, key.position, public_key);
        if key.is_reset() {
            return Some(generation_root(
                key.generation,
                self.siblings.first()?,
                &head,
            ));
        }
        if key.step() != 0 {
            return Some(head);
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
    /// Verify the opening. Settlement checks it against the current generation and slot.
    pub fn verify_signature(&self, namespace: &[u8]) -> bool {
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
        let Some(public_key) = sig.signature.recover_public_key(
            sig.label,
            tx.key.position,
            namespace,
            self.message_digest().as_ref(),
        ) else {
            return false;
        };
        sig.opening(tx.key, &public_key)
            .is_some_and(|root| root.0 == tx.key.current)
    }
}

impl Write for TransactionSignature {
    fn write(&self, buf: &mut impl BufMut) {
        self.label.write(buf);
        self.signature.write(buf);
        self.siblings.write(buf);
    }
}

impl EncodeSize for TransactionSignature {
    fn encode_size(&self) -> usize {
        Self::MIN_SIZE + self.siblings.len() * Digest::SIZE
    }
}

impl Read for TransactionSignature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self {
            label: Label::read(buf)?,
            signature: OneTimeSignature::read(buf)?,
            siblings: Vec::<Digest>::read_range(buf, ..=usize::from(MAX_HEIGHT) + 1)?,
        })
    }
}

pub(crate) fn verify_signatures<T: Sync, H: Hasher>(
    namespace: &[u8],
    transactions: &[T],
    get: impl Fn(&T) -> Option<&SignedTransaction<H>> + Sync + Send,
    strategy: &impl Strategy,
) -> bool {
    strategy.fold(
        transactions,
        || true,
        |valid, tx| valid && get(tx).is_some_and(|tx| tx.verify_signature(namespace)),
        |left, right| left && right,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};
    use core::num::NonZeroU64;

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
        assert_eq!(first.value().key.next, next.value().key.current);
        assert_eq!(first.encode_size() - next.encode_size(), 4 * Digest::SIZE);
        assert!(pay(0).is_some());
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

            // Mutate the address, amount, nonce, position, both heads, label and signature.
            let body = Transaction::<Digest>::SIZE;
            for byte in [
                1,
                65,
                73,
                88,
                89,
                body - 1,
                body,
                body + Label::SIZE,
                body + Label::SIZE + 1,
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
