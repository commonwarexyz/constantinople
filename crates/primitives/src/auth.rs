//! Each of eight payment slots advances independently. The permanent address
//! commits to all initial public keys, including the separate recovery key.
//!
//! ```text
//! address -> label + recovery key + hash(P0, P1, ... P7)
//!   slot 0    P0 -> P8 -> P16
//!   slot 1    P1 -> P9
//!   reset     generation g -> g + 1, fresh keys in all slots
//! ```

use crate::{AccountKey, Sealable, SignedTransaction, TRANSACTION_NAMESPACE, Transaction};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, EncodeSize, Error, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::{Hasher, Secret, blake3::Digest};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_wots_c::{
    BatchItem, Label, PreparedKey, PublicKey, Signature, WotsCBlake3W256, verify_batch,
};
use commonware_parallel::Strategy;
use commonware_utils::{Array, Participant, Span};
use constantinople_auth::{PublicKey as ChannelPublicKey, local::VALIDATORS};
use core::{
    fmt,
    ops::Deref,
    sync::atomic::{AtomicU64, Ordering},
};
use std::sync::Arc;

const WOTS_SCHEME: u8 = 3;
const X25519_SCHEME: u8 = 2;
const LOCAL_MAC_BASE: u8 = 0x80;
pub const SLOT_COUNT: usize = 8;
const STRIDE: u64 = SLOT_COUNT as u64;
const MAINTENANCE: u64 = u64::MAX;
const LAST_PAYMENT: u64 = u32::MAX as u64 * STRIDE - 1;
type Key = PreparedKey<WotsCBlake3W256>;
type PaymentKey = PublicKey<WotsCBlake3W256>;
type Head = [u8; PaymentKey::SIZE];
pub type TransactionSignature = Signature<WotsCBlake3W256>;

/// Scheme byte followed by the 32-byte WOTS+C wallet address or MAC channel key.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TransactionPublicKey([u8; 33]);

impl TransactionPublicKey {
    pub fn from_root(root: Digest) -> Self {
        let mut bytes = [WOTS_SCHEME; Self::SIZE];
        bytes[1..].copy_from_slice(root.as_ref());
        Self(bytes)
    }

    /// The account address. The MAC domain binds the complete sender encoding,
    /// including the mode and the designated proposer for local MAC accounts.
    pub fn root(&self) -> Digest {
        if self.is_wots() {
            return Digest(self.0[1..].try_into().expect("fixed-width root"));
        }
        Blake3::hash(&[b"constantinople/mac/address/v1", self.as_ref()])
    }

    /// Creates a sender for the original MAC admission protocol.
    pub fn x25519(key: ChannelPublicKey) -> Self {
        Self::with_channel_key(X25519_SCHEME, key)
    }

    /// Creates a sender bound to its designated proposer for local admission.
    ///
    /// # Panics
    ///
    /// Panics if the proposer ordinal falls outside the local MAC roster.
    pub fn local_mac(key: ChannelPublicKey, proposer: Participant) -> Self {
        assert!(
            usize::from(proposer) < VALIDATORS,
            "invalid local MAC proposer"
        );
        Self::with_channel_key(LOCAL_MAC_BASE + proposer.get() as u8, key)
    }

    /// Returns the channel key for an original MAC sender.
    pub fn as_x25519(&self) -> Option<ChannelPublicKey> {
        (self.0[0] == X25519_SCHEME).then(|| self.channel_key())
    }

    /// Returns the channel key and designated proposer for a local MAC sender.
    pub fn as_local_mac(&self) -> Option<(ChannelPublicKey, Participant)> {
        self.is_local_mac().then(|| {
            let ordinal = self.0[0] - LOCAL_MAC_BASE;
            (self.channel_key(), Participant::new(u32::from(ordinal)))
        })
    }

    /// Whether the sender uses either MAC admission protocol.
    pub const fn is_mac(&self) -> bool {
        Self::is_mac_scheme(self.0[0])
    }

    /// Whether the sender uses local MAC admission.
    pub const fn is_local_mac(&self) -> bool {
        Self::is_local_mac_scheme(self.0[0])
    }

    pub(crate) const fn is_mac_scheme(scheme: u8) -> bool {
        scheme == X25519_SCHEME || Self::is_local_mac_scheme(scheme)
    }

    const fn is_local_mac_scheme(scheme: u8) -> bool {
        scheme >= LOCAL_MAC_BASE && ((scheme - LOCAL_MAC_BASE) as usize) < VALIDATORS
    }

    pub(crate) const fn is_wots(&self) -> bool {
        self.0[0] == WOTS_SCHEME
    }

    fn with_channel_key(scheme: u8, key: ChannelPublicKey) -> Self {
        let mut bytes = [scheme; Self::SIZE];
        bytes[1..].copy_from_slice(key.as_ref());
        Self(bytes)
    }

    fn channel_key(&self) -> ChannelPublicKey {
        let key: [u8; ChannelPublicKey::SIZE] =
            self.0[1..].try_into().expect("fixed-width channel key");
        key.into()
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
        if bytes[0] != WOTS_SCHEME && !Self::is_mac_scheme(bytes[0]) {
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

/// All public keys installed together at first use or recovery.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub(crate) struct Keys {
    pub label: Label,
    pub recovery: Head,
    pub payments: [Head; SLOT_COUNT],
}

impl Keys {
    const SIZE: usize = Label::SIZE + (1 + SLOT_COUNT) * PaymentKey::SIZE;

    fn payment_digest(&self) -> Digest {
        Blake3::hash(&[
            b"constantinople/wallet/payments/v3",
            self.payments.as_flattened(),
        ])
    }

    fn address(&self) -> Digest {
        address(self.label, self.recovery, self.payment_digest())
    }
}

fn address(label: Label, recovery: Head, payments: Digest) -> Digest {
    Blake3::hash(&[
        b"constantinople/wallet/address/v3",
        &label,
        &recovery,
        payments.as_ref(),
    ])
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub(crate) struct Reset {
    pub keys: Keys,
    // The initial payment digest lets recovery prove the address before any payment lands.
    pub payments: Option<Digest>,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub(crate) enum Update {
    Payment {
        next: Head,
        // The current key is already signed. Its slot in the opening holds the recovery key.
        opening: Option<Arc<[Head; SLOT_COUNT]>>,
    },
    Reset(Arc<Reset>),
    Mac(u64),
}

/// Sender state update accompanying a transaction. For WOTS+C, the generation
/// and position uniquely identify a one-time signing key.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct KeyUse {
    pub generation: u64,
    pub position: u64,
    pub label: Label,
    pub current: Head,
    pub(crate) update: Update,
}

impl Default for KeyUse {
    fn default() -> Self {
        Self {
            generation: 0,
            position: STRIDE,
            label: [0; Label::SIZE],
            current: [0; PaymentKey::SIZE],
            update: Update::Payment {
                next: [0; PaymentKey::SIZE],
                opening: None,
            },
        }
    }
}

impl KeyUse {
    const PAYMENT: u8 = 0;
    const RESET: u8 = 1;
    const MAC: u8 = 2;
    const PREFIX: usize = u64::SIZE + u8::SIZE + Label::SIZE + PaymentKey::SIZE;
    pub(crate) const PAYMENT_SIZE: usize = Self::PREFIX + u64::SIZE + PaymentKey::SIZE;
    pub(crate) const OPENING_SIZE: usize = SLOT_COUNT * PaymentKey::SIZE;

    pub(crate) const fn mac(nonce: u64) -> Self {
        Self {
            generation: 0,
            position: 0,
            label: [0; Label::SIZE],
            current: [0; PaymentKey::SIZE],
            update: Update::Mac(nonce),
        }
    }

    /// Returns the sequence number for a MAC transaction.
    pub const fn mac_nonce(&self) -> Option<u64> {
        match self.update {
            Update::Mac(nonce) => Some(nonce),
            _ => None,
        }
    }

    pub const fn step(&self) -> u64 {
        self.position / STRIDE
    }

    pub const fn slot(&self) -> usize {
        (self.position % STRIDE) as usize
    }

    pub const fn is_reset(&self) -> bool {
        matches!(self.update, Update::Reset(_))
    }

    pub const fn successor(&self) -> Option<Head> {
        match self.update {
            Update::Payment { next, .. } => Some(next),
            Update::Reset(_) | Update::Mac(_) => None,
        }
    }

    pub(crate) fn opening(&self) -> Option<Keys> {
        let Update::Payment {
            opening: Some(opening),
            ..
        } = &self.update
        else {
            return None;
        };
        let mut payments = **opening;
        let recovery = core::mem::replace(&mut payments[self.slot()], self.current);
        Some(Keys {
            label: self.label,
            recovery,
            payments,
        })
    }

    pub(crate) fn valid(&self) -> bool {
        match &self.update {
            Update::Payment { next, opening } => {
                self.position <= LAST_PAYMENT
                    && self.current != *next
                    && opening.is_some() == (self.generation == 0 && self.step() == 0)
            }
            Update::Reset(reset) => {
                self.position == MAINTENANCE
                    && self.generation != u64::MAX
                    && reset.payments.is_some() == (self.generation == 0)
            }
            Update::Mac(nonce) => *self == Self::mac(*nonce),
        }
    }

    fn public_key(&self, sender: &TransactionPublicKey) -> Option<PaymentKey> {
        if !sender.is_wots() || self.mac_nonce().is_some() || !self.valid() {
            return None;
        }

        // Each generation-zero opening must independently authenticate the original address.
        // Later positions and generations are anchored in the sender's settled keys.
        if self.generation == 0 {
            let root = match &self.update {
                Update::Reset(reset) => Some(address(self.label, self.current, reset.payments?)),
                Update::Payment { .. } => self.opening().map(|keys| keys.address()),
                Update::Mac(_) => return None,
            };
            if root.is_some_and(|root| root != sender.root()) {
                return None;
            }
        }
        PaymentKey::decode(Copying(&self.current)).ok()
    }
}

impl EncodeSize for KeyUse {
    fn encode_size(&self) -> usize {
        match &self.update {
            Update::Payment { opening, .. } => {
                Self::PAYMENT_SIZE + usize::from(opening.is_some()) * Self::OPENING_SIZE
            }
            Update::Reset(reset) => {
                Self::PREFIX + Keys::SIZE + usize::from(reset.payments.is_some()) * Digest::SIZE
            }
            Update::Mac(_) => Self::PREFIX + u64::SIZE,
        }
    }
}

impl Write for KeyUse {
    fn write(&self, buf: &mut impl BufMut) {
        self.generation.write(buf);
        let action = match &self.update {
            Update::Payment { .. } => Self::PAYMENT,
            Update::Reset(_) => Self::RESET,
            Update::Mac(_) => Self::MAC,
        };
        action.write(buf);
        self.label.write(buf);
        self.current.write(buf);
        match &self.update {
            Update::Payment { next, opening } => {
                self.position.write(buf);
                next.write(buf);
                if let Some(opening) = opening {
                    buf.put_slice(opening.as_flattened());
                }
            }
            Update::Reset(reset) => {
                reset.keys.label.write(buf);
                reset.keys.recovery.write(buf);
                buf.put_slice(reset.keys.payments.as_flattened());
                if let Some(payments) = reset.payments {
                    payments.write(buf);
                }
            }
            Update::Mac(nonce) => nonce.write(buf),
        }
    }
}

impl Read for KeyUse {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let generation = u64::read(buf)?;
        let action = u8::read(buf)?;
        let label = Label::read(buf)?;
        let current = Head::read(buf)?;

        // Both optional openings have a single canonical length for the signing position.
        let read_keys = |buf: &mut _| -> Result<_, Error> {
            let mut keys = [Head::default(); SLOT_COUNT];
            for key in &mut keys {
                *key = Head::read(buf)?;
            }
            Ok(keys)
        };
        let (position, update) = match action {
            Self::RESET => {
                let keys = Keys {
                    label: Label::read(buf)?,
                    recovery: Head::read(buf)?,
                    payments: read_keys(buf)?,
                };
                let payments = (generation == 0).then(|| Digest::read(buf)).transpose()?;
                (
                    MAINTENANCE,
                    Update::Reset(Arc::new(Reset { keys, payments })),
                )
            }
            Self::PAYMENT => {
                let position = u64::read(buf)?;
                let next = Head::read(buf)?;
                let opening = (generation == 0 && position < STRIDE)
                    .then(|| read_keys(buf).map(Arc::new))
                    .transpose()?;
                (position, Update::Payment { next, opening })
            }
            Self::MAC => (0, Update::Mac(u64::read(buf)?)),
            _ => return Err(Error::Invalid("KeyUse", "unknown action")),
        };
        Ok(Self {
            generation,
            position,
            label,
            current,
            update,
        })
    }
}

/// The browser durably reserves a position before calling `sign_reserved`.
/// Native load generators can allocate positions in memory with a fresh seed.
pub struct Wallet {
    master: Secret<[u8; 32]>,
    generation: u64,
    seed: Secret<[u8; 32]>,
    keys: Keys,
    public_key: TransactionPublicKey,
    issued: AtomicU64,
    reserved: [AtomicU64; SLOT_COUNT],
}

impl Wallet {
    pub fn new(master: [u8; 32]) -> Self {
        Self::restore(master, 0)
    }

    /// Recovery uses the permanent address and the certified generation.
    pub fn restore(master: [u8; 32], generation: u64) -> Self {
        let (seed, keys) = Self::derive(&master, generation);
        let root = if generation == 0 {
            keys.address()
        } else {
            Self::derive(&master, 0).1.address()
        };
        Self {
            master: Secret::new(master),
            generation,
            seed,
            keys,
            public_key: TransactionPublicKey::from_root(root),
            issued: AtomicU64::new(0),
            reserved: Default::default(),
        }
    }

    fn derive(master: &[u8; 32], generation: u64) -> (Secret<[u8; 32]>, Keys) {
        // A key used under a different transaction format or generation must never sign again.
        let seed = Secret::new(
            Blake3::hash(&[
                b"constantinople/wallet/w256/v3",
                &generation.to_be_bytes(),
                master,
            ])
            .0,
        );
        let keys = seed.expose(|seed| {
            let label = *Blake3::hash(&[b"constantinople/wallet/label", seed])
                .first_chunk()
                .expect("digest contains a label");
            Keys {
                label,
                recovery: public_key(seed, label, MAINTENANCE),
                payments: core::array::from_fn(|i| public_key(seed, label, i as u64)),
            }
        });
        (seed, keys)
    }

    pub fn public_key(&self) -> TransactionPublicKey {
        self.public_key.clone()
    }

    pub fn fresh_slots(&self) -> u32 {
        self.reserved
            .iter()
            .filter(|step| step.load(Ordering::Relaxed) == 0)
            .count() as u32
    }

    pub const fn label(&self) -> Label {
        self.keys.label
    }

    pub const fn recovery_key(&self) -> Head {
        self.keys.recovery
    }

    /// The final successor identifies an exhausted slot and may never sign.
    pub fn commitment(&self, position: u64) -> Option<Head> {
        if position > LAST_PAYMENT + STRIDE {
            return None;
        }
        if position < STRIDE {
            return Some(self.keys.payments[position as usize]);
        }
        Some(
            self.seed
                .expose(|seed| public_key(seed, self.label(), position)),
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

        // Distribute a native sender's requests over all eight slots.
        let slot = self.issued.fetch_add(1, Ordering::Relaxed) % STRIDE;
        let step = self.reserved[slot as usize]
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < u64::from(u32::MAX)).then_some(n + 1)
            })
            .ok()?;
        self.spend(step * STRIDE + slot, tx, namespace, hasher)
    }

    /// A durable reservation may skip positions already used by another tab.
    pub fn sign_reserved(
        &self,
        position: u64,
        to: AccountKey,
        value: core::num::NonZeroU64,
    ) -> Option<SignedTransaction<Blake3>> {
        if position > LAST_PAYMENT {
            return None;
        }
        let step = position / STRIDE;
        if self.reserved[(position % STRIDE) as usize].fetch_max(step + 1, Ordering::Relaxed) > step
        {
            return None;
        }
        let tx = Transaction::payment(self.public_key(), to, value);
        self.spend(position, tx, TRANSACTION_NAMESPACE, &mut Blake3::default())
    }

    /// The recovery key has one message, independent of outstanding payments.
    pub fn reset(&self) -> Option<SignedTransaction<Blake3>> {
        let generation = self.generation.checked_add(1)?;
        let keys = self
            .master
            .expose(|master| Self::derive(master, generation).1);
        let payments = (self.generation == 0).then(|| self.keys.payment_digest());
        let key = KeyUse {
            generation: self.generation,
            position: MAINTENANCE,
            label: self.label(),
            current: self.keys.recovery,
            update: Update::Reset(Arc::new(Reset { keys, payments })),
        };
        let tx = Transaction::reset(self.public_key(), key);
        Some(self.seal(tx, TRANSACTION_NAMESPACE, &mut Blake3::default()))
    }

    fn spend<H: Hasher>(
        &self,
        position: u64,
        mut tx: Transaction<H::Digest>,
        namespace: &[u8],
        hasher: &mut H,
    ) -> Option<SignedTransaction<H>> {
        // An initial payment can arrive first even when all eight were signed concurrently.
        let opening = (self.generation == 0 && position < STRIDE).then(|| {
            let mut keys = self.keys.payments;
            keys[position as usize] = self.keys.recovery;
            Arc::new(keys)
        });
        tx.key = KeyUse {
            generation: self.generation,
            position,
            label: self.label(),
            current: self.commitment(position)?,
            update: Update::Payment {
                next: self.commitment(position + STRIDE)?,
                opening,
            },
        };
        Some(self.seal(tx, namespace, hasher))
    }

    fn seal<H: Hasher>(
        &self,
        tx: Transaction<H::Digest>,
        namespace: &[u8],
        hasher: &mut H,
    ) -> SignedTransaction<H> {
        let tx = tx.seal(hasher);
        let signature = self.seed.expose(|seed| {
            Key::sign_stateless(
                seed,
                self.label(),
                tx.key.position,
                namespace,
                tx.seal().as_ref(),
            )
        });
        SignedTransaction::new_unchecked(tx, signature)
    }
}

fn public_key(seed: &[u8; 32], label: Label, position: u64) -> Head {
    Key::public_key_only(seed, label, position)
        .as_ref()
        .try_into()
        .expect("fixed-width public key")
}

impl<H: Hasher> SignedTransaction<H> {
    fn wots_inputs(&self) -> Option<(PaymentKey, &TransactionSignature)> {
        let signature = self.wots_signature()?;
        let tx = self.value();
        if !tx.valid_action() {
            return None;
        }
        Some((tx.key.public_key(tx.sender()?)?, signature))
    }

    /// Verifies a WOTS+C signature. Settlement checks the position against the current account.
    pub fn verify_signature(&self, namespace: &[u8]) -> bool {
        let key = &self.value().key;
        self.wots_inputs().is_some_and(|(pk, signature)| {
            pk.verify(
                key.label,
                key.position,
                namespace,
                self.message_digest().as_ref(),
                signature,
            )
        })
    }
}

pub(crate) fn verify_signatures<T: Sync, H: Hasher>(
    namespace: &[u8],
    transactions: &[T],
    get: impl Fn(&T) -> Option<&SignedTransaction<H>> + Sync + Send,
    strategy: &impl Strategy,
) -> bool {
    // The same batch verifier covers payments, openings and recovery.
    let verify = |chunk: &[T]| {
        let mut payments = Vec::with_capacity(chunk.len());
        for item in chunk {
            let Some(tx) = get(item) else { return false };
            let Some((public_key, signature)) = tx.wots_inputs() else {
                return false;
            };
            payments.push((tx, public_key, signature));
        }
        let items: Vec<_> = payments
            .iter()
            .map(|(tx, public_key, signature)| {
                let key = &tx.value().key;
                BatchItem {
                    public_key,
                    label: key.label,
                    counter: key.position,
                    namespace,
                    message: tx.message_digest().as_ref(),
                    signature,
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
    use commonware_codec::{DecodeExt, Encode};
    use commonware_parallel::Sequential;
    use core::num::NonZeroU64;

    #[test]
    fn a_wots_root_equal_to_a_mac_address_still_needs_an_opening() {
        let channel = [3; 32].into();
        let mac_sender = TransactionPublicKey::x25519(channel);
        let mac_address = AccountKey::from_public_key(&mac_sender);
        let alias =
            TransactionPublicKey::from_root(Digest(mac_address.as_ref().try_into().unwrap()));
        assert_eq!(AccountKey::from_public_key(&alias), mac_address);

        let wallet = Wallet::new([35; 32]);
        let tx = Transaction::payment(alias, mac_address, NonZeroU64::MIN);
        let signed = wallet
            .spend(0, tx, TRANSACTION_NAMESPACE, &mut Blake3::default())
            .unwrap();
        let key = &signed.value().key;
        assert!(PaymentKey::decode(Copying(&key.current)).unwrap().verify(
            key.label,
            key.position,
            TRANSACTION_NAMESPACE,
            signed.message_digest().as_ref(),
            signed.signature(),
        ));

        assert!(!signed.is_mac());
        assert!(!signed.verify_signature(TRANSACTION_NAMESPACE));
        assert!(!verify_transactions(
            TRANSACTION_NAMESPACE,
            std::slice::from_ref(&signed),
            &Sequential,
        ));
        let lazy = [LazySignedTransaction::new(signed)];
        assert!(!verify_transaction_batch(
            TRANSACTION_NAMESPACE,
            &lazy,
            &Sequential,
        ));
    }

    #[test]
    fn mixed_batches_authenticate_every_opening_and_slot() {
        let wallet = Wallet::new([4; 32]);
        let to = AccountKey::from([8; 32]);
        let mut payments: Vec<_> = (0..130)
            .map(|i| wallet.sign_reserved(i, to, NonZeroU64::MIN).unwrap())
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
        assert_eq!(payments[0].encode_size(), 538);
        assert_eq!(payments[8].encode_size(), 410);
        assert_eq!(payments[130].encode_size(), 538);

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
        let wallet = Wallet::new(seed);
        let pay =
            |position| wallet.sign_reserved(position, AccountKey::from([8; 32]), NonZeroU64::MIN);

        // One slot can advance without waiting for any sibling.
        let first = pay(7).unwrap();
        let next = pay(15).unwrap();
        assert_eq!(wallet.fresh_slots(), 7);
        assert_eq!(
            first.value().key.successor(),
            Some(next.value().key.current)
        );
        assert_eq!(
            first.encode_size() - next.encode_size(),
            KeyUse::OPENING_SIZE
        );
        assert!(pay(0).is_some());
        assert_eq!(wallet.fresh_slots(), 6);
        for position in [0, 7, 15, LAST_PAYMENT + 1, u64::MAX] {
            assert!(pay(position).is_none());
        }

        // Recovery never signs a second payment, even if every slot is in doubt.
        let reset = Wallet::restore(seed, 0).reset().unwrap();
        assert_eq!(reset.encode(), wallet.reset().unwrap().encode());
        assert_eq!(
            reset.value().recipient(),
            AccountKey::from_public_key(&wallet.public_key())
        );
        assert!(reset.verify_signature(TRANSACTION_NAMESPACE));
        let new = Wallet::restore(seed, 1);
        assert_eq!(new.public_key(), wallet.public_key());
        let Update::Reset(change) = &reset.value().key.update else {
            unreachable!()
        };
        assert_eq!(new.keys, change.keys);
        assert_ne!(new.keys, wallet.keys);
        assert_eq!(new.reset().unwrap().encode_size(), 506);
        assert!(Wallet::restore(seed, u64::MAX).reset().is_none());
    }

    #[test]
    fn every_order_of_openings_converges_and_recovery_retires_them_all() {
        use crate::SigningState;

        // All nine messages are complete before any one of them lands.
        let seed = [9; 32];
        let wallet = Wallet::new(seed);
        let payments = (0..SLOT_COUNT as u64)
            .map(|slot| {
                wallet
                    .sign_reserved(slot, AccountKey::from([7; 32]), NonZeroU64::MIN)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let reset = wallet.reset().unwrap();
        assert!(verify_transactions(
            TRANSACTION_NAMESPACE,
            &payments,
            &Sequential
        ));
        assert!(reset.verify_signature(TRANSACTION_NAMESPACE));

        // Check every possible next payment from each subset. Equal subsets must
        // have identical heads, so this covers every permutation without replaying prefixes.
        let mut states = [None; 1 << SLOT_COUNT];
        states[0] = Some(SigningState::INITIAL);
        let next = Wallet::restore(seed, 1);
        let recovered = SigningState::install(1, &next.keys);
        for mask in 0..states.len() {
            let state = states[mask].unwrap();
            for (i, tx) in payments.iter().enumerate() {
                let mut after = state;
                let target = mask | (1 << i);
                assert_eq!(after.apply(&tx.value().key), target != mask);
                assert_eq!(*states[target].get_or_insert(after), after);
            }

            // Recovery may land before the first payment, between payments, or last.
            let mut after = state;
            assert!(after.apply(&reset.value().key));
            assert_eq!(after, recovered);
            assert!(!after.apply(&reset.value().key));
            for tx in &payments {
                assert!(!after.apply(&tx.value().key));
            }
            assert_eq!(after, recovered);
        }

        // A delayed opening may advance only its own slot.
        let mut state = states[1].unwrap();
        let successor = wallet
            .sign_reserved(8, AccountKey::from([3; 32]), NonZeroU64::MIN)
            .unwrap();
        assert!(successor.verify_signature(TRANSACTION_NAMESPACE));
        assert!(state.apply(&successor.value().key));
        for tx in payments.iter().skip(1) {
            assert!(state.apply(&tx.value().key));
        }
        assert_eq!(state.slots[0].step, 2);
        assert_eq!(state.slots[0].public_key, wallet.commitment(16).unwrap());
    }

    #[test]
    fn recovery_installs_every_key_even_before_the_first_payment() {
        use crate::SigningState;

        // Recover an untouched account, then recover once more with all steps still zero.
        let seed = [41; 32];
        let mut state = SigningState::INITIAL;
        for generation in [0, 1] {
            let wallet = Wallet::restore(seed, generation);
            let reset = wallet.reset().unwrap();
            assert!(reset.verify_signature(TRANSACTION_NAMESPACE));
            if generation > 0 {
                let mut wrong = reset.value().key.clone();
                wrong.current[0] ^= 1;
                assert!(!state.apply(&wrong));
            }
            assert!(state.apply(&reset.value().key));

            // A restored signer must agree with the persisted authority and every unused slot.
            state = SigningState::decode(state.encode()).unwrap();
            let restored = Wallet::restore(seed, generation + 1);
            assert_eq!(state.generation, generation + 1);
            assert_eq!(restored.public_key(), wallet.public_key());
            assert_eq!(state.label, restored.label());
            assert_eq!(state.recovery, restored.recovery_key());
            for (i, head) in state.slots.iter().enumerate() {
                assert_eq!(head.step, 0);
                assert_eq!(Some(head.public_key), restored.commitment(i as u64));
            }
        }
    }

    #[test]
    fn a_slot_exhausts_without_wrapping_or_disabling_recovery() {
        use crate::SigningState;

        // The terminal key can be checked against a proof but must never sign.
        let wallet = Wallet::new([42; 32]);
        let pay = |i| wallet.sign_reserved(i, AccountKey::from([1; 32]), NonZeroU64::MIN);
        let last = pay(LAST_PAYMENT).unwrap();
        assert!(last.verify_signature(TRANSACTION_NAMESPACE));
        let mut state = SigningState::install(0, &wallet.keys);
        let slot = last.value().key.slot();
        state.slots[slot].step = u32::MAX - 1;
        state.slots[slot].public_key = last.value().key.current;
        assert!(state.apply(&last.value().key));
        assert_eq!(state.slots[slot].step, u32::MAX);
        let terminal = LAST_PAYMENT + STRIDE;
        assert_eq!(
            state.slots[slot].public_key,
            wallet.commitment(terminal).unwrap()
        );
        assert!(pay(terminal).is_none());

        // Even a key matching that head cannot authorize another transfer.
        let mut exhausted = last.value().key.clone();
        exhausted.position = terminal;
        exhausted.current = state.slots[slot].public_key;
        exhausted.update = Update::Payment {
            next: [1; 16],
            opening: None,
        };
        let before = state;
        assert!(!state.apply(&exhausted));
        assert_eq!(state, before);
        assert!(state.apply(&pay(0).unwrap().value().key));
        assert!(state.apply(&wallet.reset().unwrap().value().key));
        assert_eq!(state.generation, 1);
        assert!(state.slots.iter().all(|head| head.step == 0));
    }

    #[test]
    fn initial_authority_binds_all_keys_to_the_address() {
        let wallet = Wallet::new([29; 32]);
        let tx = wallet
            .sign_reserved(3, AccountKey::from([1; 32]), NonZeroU64::MIN)
            .unwrap();
        let sender = wallet.public_key();

        // Check membership independently of the signature over the message.
        let key = &tx.value().key;
        assert!(key.public_key(&sender).is_some());
        for slot in 0..SLOT_COUNT {
            let mut changed = key.clone();
            let Update::Payment {
                opening: Some(opening),
                ..
            } = &mut changed.update
            else {
                unreachable!()
            };
            Arc::make_mut(opening)[slot][0] ^= 1;
            assert!(changed.public_key(&sender).is_none());
        }
        let reset = wallet.reset().unwrap();
        let mut changed = reset.value().key.clone();
        let Update::Reset(change) = &mut changed.update else {
            unreachable!()
        };
        Arc::make_mut(change).payments.as_mut().unwrap().0[0] ^= 1;
        assert!(changed.public_key(&sender).is_none());
    }

    #[test]
    fn authenticates_each_field_and_rejects_malformed_frames() {
        let wallet = Wallet::new([8; 32]);
        let pay = |i| {
            wallet
                .sign_reserved(i, AccountKey::from([3; 32]), NonZeroU64::MIN)
                .unwrap()
        };
        let restored = Wallet::restore([8; 32], 1);
        let recovered = restored
            .sign_reserved(0, AccountKey::from([9; 32]), NonZeroU64::MIN)
            .unwrap();
        for tx in [
            pay(2),
            pay(10),
            wallet.reset().unwrap(),
            recovered,
            restored.reset().unwrap(),
        ] {
            let encoded = tx.encode();
            assert!(tx.verify_signature(TRANSACTION_NAMESPACE));
            assert!(!tx.verify_signature(b"other"));
            assert_eq!(
                SignedTransaction::<Blake3>::decode(encoded.clone()).unwrap(),
                tx
            );

            // Every byte is part of the signed message or the one-time signature.
            for i in 0..encoded.len() {
                let mut changed = encoded.to_vec();
                changed[i] ^= 1;
                assert!(
                    !SignedTransaction::<Blake3>::decode(changed)
                        .is_ok_and(|tx| tx.verify_signature(TRANSACTION_NAMESPACE)),
                    "accepted byte {i}"
                );
            }

            // A short or extended frame must never decode as the same operation.
            let mut changed = encoded.to_vec();
            changed.push(0);
            assert!(SignedTransaction::<Blake3>::decode(changed).is_err());
            assert!(
                SignedTransaction::<Blake3>::decode(encoded.slice(..encoded.len() - 1)).is_err()
            );
        }
    }
}
