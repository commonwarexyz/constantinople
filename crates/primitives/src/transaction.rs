//! Constantinople transaction type and transaction wrappers.

use crate::{
    AccountKey, KeyUse, Sealable, Sealed, TransactionPublicKey, TransactionSignature,
    approval::{Authorization, BatchAuthorization},
};
use bytes::BufMut;
use commonware_codec::{
    Buf, Encode, EncodeSize, Error, FixedSize, Read, ReadExt, Write, types::lazy::Lazy,
};
use commonware_cryptography::{Digest, Hasher};
use constantinople_auth::Tags;
use core::{fmt, num::NonZeroU64};
use std::sync::Arc;

/// A transaction in the canonical block format, with a signature for WOTS+C.
pub struct SignedTransaction<H>
where
    H: Hasher,
{
    inner: Sealed<Transaction<H::Digest>, H>,
    signature: Option<TransactionSignature>,
    pub(crate) authorization: Option<Authorization>,
}

impl<H> fmt::Debug for SignedTransaction<H>
where
    H: Hasher,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedTransaction")
            .field("inner", &self.inner)
            .field("signature", &self.signature)
            .finish()
    }
}

impl<H: Hasher> Clone for SignedTransaction<H> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            signature: self.signature.clone(),
            authorization: self.authorization.clone(),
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

/// A transaction whose authentication has been accepted by the caller.
pub type VerifiedTransaction<H> = SignedTransaction<H>;

impl<H> SignedTransaction<H>
where
    H: Hasher,
{
    pub const MIN_SIZE: usize = Transaction::<H::Digest>::MAC_SIZE;
    pub const WOTS_MIN_SIZE: usize =
        Transaction::<H::Digest>::MIN_SIZE + TransactionSignature::SIZE;
    pub const MAX_SIZE: usize = Transaction::<H::Digest>::MAX_SIZE + TransactionSignature::SIZE;

    /// Wraps a WOTS+C transaction with an unchecked signature.
    ///
    /// # Panics
    ///
    /// Panics if `inner` carries a MAC nonce.
    pub fn new_unchecked(
        inner: Sealed<Transaction<H::Digest>, H>,
        signature: TransactionSignature,
    ) -> Self {
        assert!(inner.nonce().is_none(), "expected a WOTS+C transaction");
        Self {
            inner,
            signature: Some(signature),
            authorization: None,
        }
    }

    /// Wraps a MAC transaction for encoding. Admission verifies its MAC separately.
    ///
    /// # Panics
    ///
    /// Panics if `inner` is not a valid MAC payment body.
    pub fn new_mac(inner: Sealed<Transaction<H::Digest>, H>) -> Self {
        assert!(
            inner.is_mac() && inner.value != 0 && inner.key.valid(),
            "expected a MAC transaction"
        );
        Self {
            inner,
            signature: None,
            authorization: None,
        }
    }

    /// Whether the transaction uses either MAC admission protocol.
    pub const fn is_mac(&self) -> bool {
        self.signature.is_none()
    }

    /// Whether the transaction uses local MAC admission.
    pub fn is_local_mac(&self) -> bool {
        self.is_mac() && self.value().is_local_mac()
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

    /// Returns the digest of the canonical transaction body.
    pub const fn message_digest(&self) -> &H::Digest {
        self.inner.seal()
    }

    /// Returns the WOTS+C signature.
    ///
    /// # Panics
    ///
    /// Panics for MAC transactions. Use [`Self::wots_signature`] for mixed inputs.
    pub const fn signature(&self) -> &TransactionSignature {
        self.wots_signature().expect("expected a WOTS+C signature")
    }

    /// Returns the signature if the transaction uses WOTS+C.
    pub const fn wots_signature(&self) -> Option<&TransactionSignature> {
        self.signature.as_ref()
    }

    /// Attaches proposer-only private MAC fields to a MAC transaction.
    ///
    /// Fields are shared via [`Arc`] in memory and are never written to the wire, formatted by
    /// [`fmt::Debug`], compared by [`PartialEq`], or included in the transaction seal.
    ///
    /// # Panics
    ///
    /// Panics if `self` is not a MAC transaction or already carries detached batch authorization.
    pub fn with_mac_fields(mut self, fields: Tags) -> Self {
        assert!(self.is_mac(), "expected a MAC transaction");
        assert!(
            self.batch_authorization().is_none(),
            "MAC transaction already carries detached approval authorization"
        );
        self.authorization = Some(Authorization::Fields(Arc::new(fields)));
        self
    }

    /// Returns the proposer-only private MAC fields, if attached locally.
    pub fn mac_fields(&self) -> Option<&Tags> {
        self.authorization
            .as_ref()
            .and_then(Authorization::mac_fields)
    }

    /// Whether this transaction carries private detached batch approval authorization.
    pub const fn has_mac_authorization(&self) -> bool {
        self.batch_authorization().is_some()
    }

    pub(crate) const fn batch_authorization(&self) -> Option<&BatchAuthorization> {
        match &self.authorization {
            Some(authorization) => authorization.batch(),
            None => None,
        }
    }
}

impl<H> Write for SignedTransaction<H>
where
    H: Hasher,
{
    fn write(&self, buf: &mut impl BufMut) {
        self.inner.write(buf);
        if let Some(signature) = &self.signature {
            signature.write(buf);
        }
    }
}

impl<H> EncodeSize for SignedTransaction<H>
where
    H: Hasher,
{
    fn encode_size(&self) -> usize {
        self.inner.encode_size()
            + usize::from(self.signature.is_some()) * TransactionSignature::SIZE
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
        if !inner.key.valid() {
            return Err(Error::Invalid(
                "SignedTransaction",
                "invalid signing position or successor",
            ));
        }
        let signature = (inner.nonce().is_none())
            .then(|| TransactionSignature::read(buf))
            .transpose()?;
        Ok(Self {
            inner,
            signature,
            authorization: None,
        })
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
    /// The WOTS+C key change or MAC nonce.
    pub key: KeyUse,
    /// The digest type.
    pub _digest: core::marker::PhantomData<D>,
}

const _: () = assert!(
    Transaction::<commonware_cryptography::blake3::Digest>::MAC_SIZE
        <= constantinople_auth::local::MESSAGE_BYTES
);

impl<D: Digest> Transaction<D> {
    /// Unsigned WOTS+C payment body with no opening.
    pub const MIN_SIZE: usize =
        TransactionPublicKey::SIZE + KeyUse::PAYMENT_SIZE + AccountKey::SIZE + u64::SIZE;
    /// Both an initial payment and an initial reset fit this bound.
    pub const MAX_SIZE: usize = Self::MIN_SIZE + KeyUse::OPENING_SIZE;
    /// MAC body, also the full transaction encoding used in blocks.
    pub const MAC_SIZE: usize = TransactionPublicKey::SIZE + AccountKey::SIZE + 2 * u64::SIZE;

    /// Creates a WOTS+C payment.
    ///
    /// # Panics
    ///
    /// Panics if `sender` is a MAC account.
    pub fn new(sender: TransactionPublicKey, to: TransactionPublicKey, value: NonZeroU64) -> Self {
        Self::payment(sender, AccountKey::from_public_key(&to), value)
    }

    pub(crate) fn payment(
        sender: TransactionPublicKey,
        destination: AccountKey,
        value: NonZeroU64,
    ) -> Self {
        assert!(sender.is_wots(), "expected a WOTS+C sender");
        Self {
            sender: Lazy::new(sender),
            destination,
            value: value.get(),
            key: KeyUse::default(),
            _digest: core::marker::PhantomData,
        }
    }

    /// Creates a payment from an original or local MAC sender.
    ///
    /// # Panics
    ///
    /// Panics if `sender` is a WOTS+C account.
    pub fn mac(
        sender: TransactionPublicKey,
        to: AccountKey,
        value: NonZeroU64,
        nonce: u64,
    ) -> Self {
        assert!(sender.is_mac(), "expected a MAC sender");
        Self {
            sender: Lazy::new(sender),
            destination: to,
            value: value.get(),
            key: KeyUse::mac(nonce),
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
        if self.nonce().is_some() {
            return self.value != 0 && self.is_mac();
        }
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

    /// Whether the transaction uses either MAC admission protocol.
    pub fn is_mac(&self) -> bool {
        self.nonce().is_some() && self.sender().is_some_and(TransactionPublicKey::is_mac)
    }

    /// Whether the transaction uses local MAC admission.
    pub fn is_local_mac(&self) -> bool {
        self.nonce().is_some()
            && self
                .sender()
                .is_some_and(TransactionPublicKey::is_local_mac)
    }

    /// Returns the sequence number for a MAC transaction.
    pub const fn nonce(&self) -> Option<u64> {
        self.key.mac_nonce()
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
        if let Some(nonce) = self.nonce() {
            self.destination.write(buf);
            self.value.write(buf);
            nonce.write(buf);
            return;
        }
        self.key.write(buf);
        if !self.key.is_reset() {
            self.destination.write(buf);
            self.value.write(buf);
        }
    }
}

impl<D: Digest> EncodeSize for Transaction<D> {
    fn encode_size(&self) -> usize {
        if self.nonce().is_some() {
            return Self::MAC_SIZE;
        }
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
        let scheme = *buf.chunk().first().ok_or(Error::EndOfBuffer)?;
        let sender = Lazy::<TransactionPublicKey>::read(buf)?;
        let (key, destination, value) = if TransactionPublicKey::is_mac_scheme(scheme) {
            let destination = AccountKey::read(buf)?;
            let value = u64::read(buf)?;
            let nonce = u64::read(buf)?;
            (KeyUse::mac(nonce), destination, value)
        } else {
            let key = KeyUse::read(buf)?;
            if key.mac_nonce().is_some() {
                return Err(Error::Invalid("Transaction", "invalid MAC sender"));
            }

            // A reset has a single canonical destination and cannot carry funds.
            let (destination, value) = if key.is_reset() {
                let public_key = sender
                    .get()
                    .ok_or(Error::Invalid("Transaction", "invalid reset sender"))?;
                (AccountKey::from_public_key(public_key), 0)
            } else {
                (AccountKey::read(buf)?, u64::read(buf)?)
            };
            (key, destination, value)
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
    use commonware_utils::Participant;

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
    fn mac_wire_is_canonical_and_has_no_signature() {
        let channel = [0x24; 32].into();
        let recipient = AccountKey::from([0x42; 32]);
        for (scheme, sender, proposer) in [
            (2, TransactionPublicKey::x25519(channel), None),
            (
                0x80,
                TransactionPublicKey::local_mac(channel, Participant::new(0)),
                Some(Participant::new(0)),
            ),
            (
                0xb1,
                TransactionPublicKey::local_mac(channel, Participant::new(49)),
                Some(Participant::new(49)),
            ),
        ] {
            let tx = Transaction::mac(sender.clone(), recipient, NonZeroU64::MIN, 87);
            let tx = SignedTransaction::new_mac(tx.seal(&mut Blake3::default()));
            let encoded = tx.encode();
            let mut expected = vec![scheme];
            expected.extend_from_slice(channel.as_ref());
            expected.extend_from_slice(recipient.as_ref());
            expected.extend_from_slice(&1u64.to_be_bytes());
            expected.extend_from_slice(&87u64.to_be_bytes());
            assert_eq!(encoded, expected);
            assert_eq!(encoded.len(), Transaction::<blake3::Digest>::MAC_SIZE);
            assert_eq!(encoded.len(), 81);
            assert_eq!(tx.inner().encode(), encoded);

            let decoded = SignedTransaction::<Blake3>::decode(encoded.clone()).unwrap();
            assert_eq!(decoded, tx);
            assert!(decoded.is_mac());
            assert_eq!(decoded.is_local_mac(), proposer.is_some());
            assert_eq!(decoded.value().nonce(), Some(87));
            assert_eq!(decoded.value().sender(), Some(&sender));
            assert_eq!(sender.as_local_mac(), proposer.map(|i| (channel, i)));
            assert_eq!(sender.as_x25519(), proposer.is_none().then_some(channel));
            assert!(decoded.wots_signature().is_none());

            let mut trailing = encoded.to_vec();
            trailing.push(0);
            assert!(SignedTransaction::<Blake3>::decode(trailing).is_err());
            assert!(SignedTransaction::<Blake3>::decode(encoded.slice(..80)).is_err());
            let mut zero_value = encoded.to_vec();
            zero_value[65..73].fill(0);
            assert!(SignedTransaction::<Blake3>::decode(zero_value).is_err());
            let mut unknown_scheme = encoded.to_vec();
            unknown_scheme[0] = 0xb2;
            assert!(TransactionPublicKey::decode(Copying(&unknown_scheme[..33])).is_err());
            assert!(SignedTransaction::<Blake3>::decode(unknown_scheme).is_err());
        }
    }

    #[test]
    fn wots_opening_successor_and_reset_keep_their_wire_forms() {
        let wallet = crate::Wallet::new([7; 32]);
        let recipient = AccountKey::from([9; 32]);
        let txs = [
            wallet.sign_reserved(0, recipient, NonZeroU64::MIN).unwrap(),
            wallet.sign_reserved(8, recipient, NonZeroU64::MIN).unwrap(),
            wallet.reset().unwrap(),
        ];
        for ((tx, action), size) in txs.into_iter().zip([0, 0, 1]).zip([538, 410, 538]) {
            let encoded = tx.encode();
            assert_eq!(encoded.len(), size);
            assert_eq!(encoded[0], 3);
            assert_eq!(&encoded[1..33], wallet.public_key().root().as_ref());
            assert_eq!(encoded[41], action);
            assert_eq!(
                &encoded[size - TransactionSignature::SIZE..],
                tx.signature().as_ref()
            );

            let decoded = SignedTransaction::<Blake3>::decode(encoded.clone()).unwrap();
            assert_eq!(decoded.encode(), encoded);
            assert_eq!(decoded, tx);
            assert!(!decoded.is_mac());
            assert!(decoded.verify_signature(crate::TRANSACTION_NAMESPACE));
        }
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

    fn sample_tags(seed: u8, bits: u32, count: usize) -> constantinople_auth::Tags {
        let mut tags = constantinople_auth::Tags::with_capacity(bits, count);
        for index in 0..count {
            let key = constantinople_auth::PrivateKey::from([seed.wrapping_add(index as u8); 32]);
            let shared = key.with_validator(b"test-tags", &key.public_key()).unwrap();
            let tag = shared
                .tag
                .tag(Participant::new(index as u32), &[seed; 32], bits);
            tags.push(&tag);
        }
        tags
    }

    #[test]
    fn mac_fields_stay_local_via_arc_and_never_leak_to_wire_debug_equality_or_seal() {
        let channel = [0x24; 32].into();
        let recipient = AccountKey::from([0x42; 32]);
        for (sender, bits) in [
            (TransactionPublicKey::x25519(channel), 21),
            (
                TransactionPublicKey::local_mac(channel, Participant::new(7)),
                96,
            ),
        ] {
            let tx = Transaction::mac(sender, recipient, NonZeroU64::MIN, 5);
            let bare = SignedTransaction::new_mac(tx.seal(&mut Blake3::default()));
            assert!(bare.mac_fields().is_none());

            let fields = sample_tags(0xa5, bits, 4);
            let other_fields = sample_tags(0x5a, bits, 4);
            assert_ne!(fields, other_fields);

            let tagged = bare.clone().with_mac_fields(fields.clone());
            let other_tagged = bare.clone().with_mac_fields(other_fields.clone());
            assert!(!bare.has_mac_authorization());
            assert!(!tagged.has_mac_authorization());
            assert_eq!(tagged.mac_fields(), Some(&fields));
            assert_eq!(other_tagged.mac_fields(), Some(&other_fields));

            // Clones share the underlying Tags allocation via Arc.
            let cloned = tagged.clone();
            assert!(core::ptr::eq(
                tagged.mac_fields().unwrap(),
                cloned.mac_fields().unwrap()
            ));

            // Wire encoding, size, seal, equality, and Debug ignore private fields.
            let wire = tagged.encode();
            assert_eq!(wire, bare.encode());
            assert_eq!(wire.len(), Transaction::<blake3::Digest>::MAC_SIZE);
            assert_eq!(
                tagged.encode_size(),
                Transaction::<blake3::Digest>::MAC_SIZE
            );
            assert_eq!(tagged.message_digest(), bare.message_digest());
            assert_eq!(tagged, bare);
            assert_eq!(tagged, other_tagged);
            let debug = format!("{tagged:?}");
            assert_eq!(debug, format!("{bare:?}"));
            assert!(!debug.contains(&format!("{fields:?}")));

            // Wire round trip never reconstructs proposer-only private fields.
            let decoded = SignedTransaction::<Blake3>::decode(wire).unwrap();
            assert_eq!(decoded, tagged);
            assert!(decoded.mac_fields().is_none());
        }
    }

    #[test]
    #[should_panic(expected = "expected a MAC transaction")]
    fn with_mac_fields_rejects_wots_transaction() {
        let wots = crate::Wallet::new([7; 32])
            .sign_reserved(0, AccountKey::from([9; 32]), NonZeroU64::MIN)
            .unwrap();
        let _ = wots.with_mac_fields(sample_tags(1, 21, 1));
    }
}
