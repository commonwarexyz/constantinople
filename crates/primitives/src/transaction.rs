//! Constantinople transaction type and transaction wrappers.

use crate::{AccountKey, KeyUse, Sealable, Sealed, TransactionPublicKey, TransactionSignature};
use bytes::BufMut;
use commonware_codec::{
    Buf, Encode, EncodeSize, Error, FixedSize, Read, ReadExt, Write, types::lazy::Lazy,
};
use commonware_cryptography::{Digest, Hasher};
use core::num::NonZeroU64;

/// A signed transaction accepted by the canonical block format.
#[derive(Debug)]
pub struct SignedTransaction<H>
where
    H: Hasher,
{
    inner: Sealed<Transaction<H::Digest>, H>,
    signature: TransactionSignature,
}

impl<H: Hasher> Clone for SignedTransaction<H> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            signature: self.signature.clone(),
        }
    }
}

impl<H> PartialEq for SignedTransaction<H>
where
    H: Hasher,
{
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner && self.signature == other.signature
    }
}

impl<H> Eq for SignedTransaction<H> where H: Hasher {}

/// A signed transaction whose signature has been accepted by the caller.
pub type VerifiedTransaction<H> = SignedTransaction<H>;

impl<H> SignedTransaction<H>
where
    H: Hasher,
{
    pub const MIN_SIZE: usize = Transaction::<H::Digest>::MIN_SIZE + TransactionSignature::SIZE;
    pub const MAX_SIZE: usize = Transaction::<H::Digest>::MAX_SIZE + TransactionSignature::SIZE;

    /// Creates a signed transaction without checking the signature.
    pub const fn new_unchecked(
        inner: Sealed<Transaction<H::Digest>, H>,
        signature: TransactionSignature,
    ) -> Self {
        Self { inner, signature }
    }

    /// Returns the inner sealed transaction.
    pub fn into_inner(self) -> Sealed<Transaction<H::Digest>, H> {
        self.inner
    }

    /// Returns a reference to the inner sealed transaction.
    pub const fn inner(&self) -> &Sealed<Transaction<H::Digest>, H> {
        &self.inner
    }

    /// Returns a reference to the transaction.
    pub fn value(&self) -> &Transaction<H::Digest> {
        self.inner()
    }

    /// Returns the transaction digest that was signed.
    pub const fn message_digest(&self) -> &H::Digest {
        self.inner.seal()
    }

    /// Returns the decoded transaction signature.
    pub const fn signature(&self) -> &TransactionSignature {
        &self.signature
    }
}

impl<H> Write for SignedTransaction<H>
where
    H: Hasher,
{
    fn write(&self, buf: &mut impl BufMut) {
        self.inner.write(buf);
        self.signature.write(buf);
    }
}

impl<H> EncodeSize for SignedTransaction<H>
where
    H: Hasher,
{
    fn encode_size(&self) -> usize {
        self.inner.encode_size() + self.signature.encode_size()
    }
}

// Encoding borrowed transactions lets collections like `Vec<&SignedTransaction>`
// encode without cloning each transaction first.
impl<H> Write for &SignedTransaction<H>
where
    H: Hasher,
{
    fn write(&self, buf: &mut impl BufMut) {
        (**self).write(buf);
    }
}

impl<H> EncodeSize for &SignedTransaction<H>
where
    H: Hasher,
{
    fn encode_size(&self) -> usize {
        (**self).encode_size()
    }
}

impl<H> Read for SignedTransaction<H>
where
    H: Hasher,
{
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        let inner = Sealed::<Transaction<H::Digest>, H>::read(buf)?;
        let signature = TransactionSignature::read(buf)?;
        if !inner.key.valid() {
            return Err(Error::Invalid(
                "SignedTransaction",
                "invalid signing position or successor",
            ));
        }
        Ok(Self { inner, signature })
    }
}

/// A transaction on the Constantinople blockchain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Transaction<D: Digest> {
    /// The sender public key, decoded lazily on demand.
    pub sender: Lazy<TransactionPublicKey>,
    /// A reset is addressed to the sender.
    destination: AccountKey,
    /// A positive payment or zero for a wallet reset.
    pub value: u64,
    /// The signing slot, current commitment and its replacement.
    pub key: KeyUse,
    /// The digest type.
    pub _digest: core::marker::PhantomData<D>,
}

impl<D: Digest> Transaction<D> {
    /// Unsigned payment body with no opening.
    pub const MIN_SIZE: usize =
        TransactionPublicKey::SIZE + KeyUse::PAYMENT_SIZE + AccountKey::SIZE + u64::SIZE;
    /// Both an initial payment and an initial reset fit this bound.
    pub const MAX_SIZE: usize = Self::MIN_SIZE + KeyUse::OPENING_SIZE;

    /// Creates a new transaction.
    pub fn new(sender: TransactionPublicKey, to: TransactionPublicKey, value: NonZeroU64) -> Self {
        Self::payment(sender, AccountKey::from_public_key(&to), value)
    }

    pub(crate) fn payment(
        sender: TransactionPublicKey,
        destination: AccountKey,
        value: NonZeroU64,
    ) -> Self {
        Self {
            sender: Lazy::new(sender),
            destination,
            value: value.get(),
            key: KeyUse::default(),
            _digest: core::marker::PhantomData,
        }
    }

    pub(crate) fn reset(sender: TransactionPublicKey, key: KeyUse) -> Self {
        Self {
            destination: AccountKey::from_public_key(&sender),
            sender: Lazy::new(sender),
            value: 0,
            key,
            _digest: core::marker::PhantomData,
        }
    }

    pub(crate) fn valid_action(&self) -> bool {
        if !self.key.is_reset() {
            return self.value != 0;
        }
        self.value == 0
            && self
                .sender()
                .is_some_and(|s| AccountKey::from_public_key(s) == self.destination)
    }

    pub const fn recipient(&self) -> AccountKey {
        self.destination
    }

    /// Returns the decoded sender public key.
    pub fn sender(&self) -> Option<&TransactionPublicKey> {
        self.sender.get()
    }

    /// Returns the lazily decoded sender public key.
    pub const fn sender_lazy(&self) -> &Lazy<TransactionPublicKey> {
        &self.sender
    }

    /// Hashes the consensus-encoded transaction to produce a [`Digest`].
    ///
    /// If you want to cache the hash, consider using the [`Sealable`] trait.
    ///
    /// [`Digest`]: Digest
    pub fn hash_slow<H: Hasher>(&self, hasher: &mut H) -> H::Digest {
        hasher.update(&self.encode());
        crate::finalize_in_place(hasher)
    }

    /// Spends one key from the sender's wallet. Returns `None` on mismatch or exhaustion.
    pub fn seal_and_sign<H: Hasher<Digest = D>>(
        self,
        signer: &crate::Wallet,
        namespace: &[u8],
        hasher: &mut H,
    ) -> Option<SignedTransaction<H>> {
        signer.sign(self, namespace, hasher)
    }
}

impl<D: Digest> Write for Transaction<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.sender.write(buf);
        self.key.write(buf);
        if !self.key.is_reset() {
            self.destination.write(buf);
            self.value.write(buf);
        }
    }
}

impl<D: Digest> EncodeSize for Transaction<D> {
    fn encode_size(&self) -> usize {
        TransactionPublicKey::SIZE
            + self.key.encode_size()
            + if self.key.is_reset() {
                0
            } else {
                AccountKey::SIZE + u64::SIZE
            }
    }
}

impl<D: Digest> Read for Transaction<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, Error> {
        let sender = Lazy::<TransactionPublicKey>::read(buf)?;
        let key = KeyUse::read(buf)?;

        // A reset has a single canonical destination and cannot carry funds.
        let (destination, value) = if key.is_reset() {
            let public_key = sender
                .get()
                .ok_or(Error::Invalid("Transaction", "invalid reset sender"))?;
            (AccountKey::from_public_key(public_key), 0)
        } else {
            (AccountKey::read(buf)?, u64::read(buf)?)
        };
        let tx = Self {
            sender,
            destination,
            value,
            key,
            _digest: core::marker::PhantomData,
        };
        if !tx.valid_action() {
            return Err(Error::Invalid(
                "Transaction",
                "invalid payment or wallet reset",
            ));
        }
        Ok(tx)
    }
}

impl<D: Digest> Sealable for Transaction<D> {
    type SealDigest = D;

    fn seal<H: Hasher<Digest = Self::SealDigest>>(self, hasher: &mut H) -> Sealed<Self, H> {
        let seal = self.hash_slow(hasher);
        Sealed::new_unchecked(self, seal)
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<D: Digest> arbitrary::Arbitrary<'_> for Transaction<D> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            sender: Lazy::new(TransactionPublicKey::from_root(u.arbitrary()?)),
            destination: AccountKey::from(<[u8; 32]>::arbitrary(u)?),
            value: u.int_in_range(1..=u64::MAX)?,
            key: KeyUse::default(),
            _digest: core::marker::PhantomData,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::Sealable;
    use arbitrary::{Arbitrary, unstructured::Unstructured};
    use commonware_codec::{Copying, DecodeExt, EncodeSize};
    use commonware_cryptography::blake3;
    use commonware_cryptography_blake3::Blake3;

    fn test_sender() -> TransactionPublicKey {
        TransactionPublicKey::from_root(blake3::Digest([7; 32]))
    }

    #[test]
    fn test_roundtrip_transaction_consensus() {
        let reference_tx: Transaction<blake3::Digest> =
            Transaction::arbitrary(&mut Unstructured::new(&[])).unwrap();

        let mut encoded = Vec::with_capacity(reference_tx.encode_size());
        reference_tx.write(&mut encoded);

        let decoded =
            Transaction::<blake3::Digest>::decode(encoded).expect("decoding should succeed");

        assert_eq!(
            decoded, reference_tx,
            "Decoded transaction should match the original"
        );
    }

    #[test]
    fn transaction_hash_slow_deterministic() {
        let tx: Transaction<blake3::Digest> =
            Transaction::arbitrary(&mut Unstructured::new(&[])).unwrap();
        let hasher = &mut Blake3::default();

        let h1 = tx.hash_slow(hasher);
        let h2 = tx.hash_slow(hasher);
        assert_eq!(h1, h2, "hash_slow should be deterministic");
    }

    #[test]
    fn transaction_seal_matches_hash_slow() {
        let tx: Transaction<blake3::Digest> =
            Transaction::arbitrary(&mut Unstructured::new(&[])).unwrap();
        let hasher = &mut Blake3::default();

        let expected = tx.hash_slow(hasher);
        let sealed = tx.seal(hasher);
        assert_eq!(*sealed.seal(), expected);
    }

    #[test]
    fn transaction_roundtrip() {
        let tx = Transaction::<blake3::Digest>::new(
            test_sender(),
            test_sender(),
            NonZeroU64::new(12_345).expect("test value should be non-zero"),
        );

        let mut buf = Vec::with_capacity(tx.encode_size());
        tx.write(&mut buf);

        let decoded = Transaction::<blake3::Digest>::decode(buf).expect("decoding should succeed");
        assert_eq!(decoded, tx);
    }

    #[test]
    fn transaction_encode_size_matches_written() {
        let tx = Transaction::<blake3::Digest>::new(
            test_sender(),
            test_sender(),
            NonZeroU64::new(u64::MAX).expect("max value should be non-zero"),
        );

        let expected = tx.encode_size();
        let mut buf = Vec::new();
        tx.write(&mut buf);
        assert_eq!(buf.len(), expected);
    }

    #[test]
    fn zero_value_payment_is_rejected() {
        let sender = test_sender();
        let tx = Transaction::<blake3::Digest>::new(
            sender.clone(),
            test_sender(),
            NonZeroU64::new(1).expect("test value should be non-zero"),
        );

        let mut buf = Vec::new();
        sender.write(&mut buf);
        tx.key.write(&mut buf);
        tx.destination.write(&mut buf);
        0u64.write(&mut buf);

        let result = Transaction::<blake3::Digest>::decode(buf);
        assert!(result.is_err(), "a payment must not be empty");
    }

    #[test]
    fn transaction_decode_defers_sender_validation() {
        let invalid_sender = (0u8..=u8::MAX)
            .flat_map(|first| (0u8..=u8::MAX).map(move |last| (first, last)))
            .find_map(|(first, last)| {
                let mut candidate = [0; TransactionPublicKey::SIZE];
                candidate[0] = 0;
                candidate[1] = first;
                candidate[TransactionPublicKey::SIZE - 1] = last;

                TransactionPublicKey::decode(Copying(&candidate))
                    .is_err()
                    .then_some(candidate)
            })
            .expect("test should find invalid sender bytes");

        let mut buf = Vec::new();
        invalid_sender.write(&mut buf);
        KeyUse::default().write(&mut buf);
        AccountKey::from_public_key(&test_sender()).write(&mut buf);
        1u64.write(&mut buf);

        let decoded = Transaction::<blake3::Digest>::decode(buf)
            .expect("decoding should defer sender validation");

        assert!(decoded.sender().is_none());
    }
}
