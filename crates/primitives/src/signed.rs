//! Signed value containers.
//!
//! This module builds on the [`Sealed`] wrapper to add cryptographic
//! signatures:
//!
//! - [`Signed`]: A [`Sealed`] value with an attached signature over its seal.
//! - [`Signable`]: A convenience trait for types that are [`Sealable`],
//!   providing a one-step `seal_and_sign` method.

use crate::{
    Sealable, Sealed, SignedTransaction, TransactionPublicKey,
    approval::{MAX_PROOF_SIZE, MIN_PROOF_SIZE},
    auth::verify_signatures,
};
use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{
    Buf, DecodeExt, Encode, EncodeSize, Error, FixedSize, RangeCfg, Read, ReadExt, Viewing, Write,
    types::lazy::Lazy,
};
use commonware_cryptography::{Hasher, PublicKey, Signature, Signer, Verifier};
use commonware_parallel::Strategy;
use std::sync::{Arc, OnceLock};

/// A [`Sealed`] object with an attached signature over its seal.
#[derive(Debug)]
pub struct Signed<T, H, Sig>
where
    H: Hasher,
    Sig: Signature,
{
    inner: Sealed<T, H>,
    signature: Lazy<Sig>,
}

impl<T, H, Sig> Clone for Signed<T, H, Sig>
where
    T: Clone,
    H: Hasher,
    Sig: Signature,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            signature: self.signature.clone(),
        }
    }
}

impl<T, H, Sig> PartialEq for Signed<T, H, Sig>
where
    T: PartialEq,
    H: Hasher,
    Sig: Signature,
{
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner && self.signature == other.signature
    }
}

impl<T, H, Sig> Eq for Signed<T, H, Sig>
where
    T: Eq,
    H: Hasher,
    Sig: Signature,
{
}

impl<T, H, Sig> Signed<T, H, Sig>
where
    H: Hasher,
    Sig: Signature,
{
    /// Creates a new [`Signed`] instance by signing the seal of `inner`.
    pub fn new(
        inner: Sealed<T, H>,
        namespace: &[u8],
        signer: &impl Signer<Signature = Sig>,
    ) -> Self {
        let signature = signer.sign(namespace, inner.seal().as_ref());
        Self {
            inner,
            signature: Lazy::new(signature),
        }
    }

    /// Creates a new [`Signed`] instance with the given sealed value and signature.
    ///
    /// The caller must ensure `signature` is a valid signature over `inner.seal()`.
    pub const fn new_unchecked(inner: Sealed<T, H>, signature: Sig) -> Self {
        Self {
            inner,
            signature: Lazy::new(signature),
        }
    }

    /// Returns the inner sealed value.
    pub fn into_inner(self) -> Sealed<T, H> {
        self.inner
    }

    /// Returns a reference to the inner sealed value.
    pub const fn inner(&self) -> &Sealed<T, H> {
        &self.inner
    }

    /// Returns a reference to the innermost value.
    pub fn value(&self) -> &T {
        self.inner()
    }

    /// Returns the message digest of the inner value.
    pub const fn message_digest(&self) -> &H::Digest {
        self.inner.seal()
    }

    /// Returns the lazily decoded signature.
    pub const fn signature_lazy(&self) -> &Lazy<Sig> {
        &self.signature
    }

    /// Returns the decoded signature.
    pub fn signature(&self) -> Option<&Sig> {
        self.signature.get()
    }

    /// Verifies the signature against `public_key`.
    pub fn verify<P>(&self, namespace: &[u8], public_key: &P) -> bool
    where
        P: PublicKey + Verifier<Signature = Sig>,
    {
        let Some(signature) = self.signature() else {
            return false;
        };

        public_key.verify(namespace, self.message_digest().as_ref(), signature)
    }
}

impl<T, H, Sig> Write for Signed<T, H, Sig>
where
    T: Write,
    H: Hasher,
    Sig: Signature,
{
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.inner.write(buf);
        self.signature.write(buf);
    }
}

impl<T, H, Sig> FixedSize for Signed<T, H, Sig>
where
    T: FixedSize,
    H: Hasher,
    Sig: Signature,
{
    const SIZE: usize = T::SIZE + Sig::SIZE;
}

impl<T, H, Sig> Read for Signed<T, H, Sig>
where
    T: Read + Sealable<SealDigest = H::Digest>,
    H: Hasher,
    Sig: Signature,
{
    type Cfg = <T as Read>::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        let inner = Sealed::<T, H>::read_cfg(buf, cfg)?;
        let signature = Lazy::<Sig>::read(buf)?;
        Ok(Self { inner, signature })
    }
}

#[cfg(any(feature = "arbitrary", test))]
impl<'a, T, H, Sig> arbitrary::Arbitrary<'a> for Signed<T, H, Sig>
where
    T: arbitrary::Arbitrary<'a> + Sealable<SealDigest = H::Digest>,
    H: Hasher,
    Sig: Signature + arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            inner: u.arbitrary::<T>()?.seal(&mut H::default()),
            signature: Lazy::new(u.arbitrary()?),
        })
    }
}

/// A type that can be sealed and signed.
pub trait Signable: Sealable {
    /// Seals and signs the value.
    fn seal_and_sign<H, S>(
        self,
        signer: &S,
        namespace: &[u8],
        hasher: &mut H,
    ) -> Signed<Self, H, S::Signature>
    where
        H: Hasher<Digest = Self::SealDigest>,
        S: Signer,
        Self: Sized,
    {
        let sealed = self.seal(hasher);
        Signed::new(sealed, namespace, signer)
    }
}

impl<T: Sealable> Signable for T {}

/// A lazily decoded signed transaction.
///
/// `pending` holds the encoded signed transaction without the lazy length prefix, and encoding
/// copies it whenever it is present. Whenever a decoded value is present too, `pending` is that
/// value's encoding. A value decoded from `pending` encodes back to the same bytes, because each
/// field of a signed transaction is written as the bytes it was read from, every integer and
/// length has a fixed width, and decoding rejects trailing bytes. [`Self::pack`] is the only
/// place that gives `pending` to a transaction that already has a value, and it stores the bytes
/// that transaction encoded to.
/// A MAC group head may also carry detached evidence after the canonical transaction bytes.
pub struct LazySignedTransaction<H>
where
    H: Hasher,
{
    pending: Option<Bytes>,
    value: Arc<OnceLock<Option<SignedTransaction<H>>>>,
    pub(crate) approval: Option<Arc<Bytes>>,
}

impl<H: Hasher> Clone for LazySignedTransaction<H> {
    fn clone(&self) -> Self {
        Self {
            pending: self.pending.clone(),
            value: Arc::clone(&self.value),
            approval: self.approval.clone(),
        }
    }
}

impl<H> LazySignedTransaction<H>
where
    H: Hasher,
{
    const MAX_MAC_FRAME: usize = SignedTransaction::<H>::MIN_SIZE + MAX_PROOF_SIZE;

    /// Creates a lazy transaction from an already decoded value.
    pub fn new(value: SignedTransaction<H>) -> Self {
        Self {
            pending: None,
            value: Arc::new(Some(value).into()),
            approval: None,
        }
    }

    /// Whether this frame carries detached MAC approval evidence.
    pub const fn has_approval(&self) -> bool {
        self.approval.is_some()
    }

    /// Returns the decoded transaction, if decoding succeeds.
    pub fn get(&self) -> Option<&SignedTransaction<H>> {
        self.value
            .get_or_init(|| {
                let bytes = self
                    .pending
                    .as_ref()
                    .expect("pending bytes must exist when value is absent");
                SignedTransaction::decode(Viewing::new(bytes)).ok()
            })
            .as_ref()
    }

    /// Consumes the lazy transaction, returning the decoded value if decoding
    /// succeeds.
    ///
    /// Moves the cached value out when this handle is its only owner; clones
    /// only when the decoded value is still shared with another handle.
    pub fn into_value(self) -> Option<SignedTransaction<H>> {
        self.get()?;
        match Arc::try_unwrap(self.value) {
            Ok(value) => value.into_inner().flatten(),
            Err(shared) => shared.get().expect("value was forced above").clone(),
        }
    }

    /// Returns the encoded signed transaction bytes without the lazy length prefix.
    ///
    /// If this value came from block decoding or was packed, this shares the bytes it holds
    /// and does not materialize the transaction.
    pub fn encoded_signed_transaction(&self) -> Bytes {
        if let Some(bytes) = &self.pending {
            return bytes.clone();
        }

        self.get()
            .expect("lazy signed transaction must have a value")
            .encode()
    }

    /// Moves the encodings of `transactions` into one shared buffer, in order.
    ///
    /// Packing changes neither the bytes a transaction encodes to nor its decoded value, so
    /// proposer-only in-memory metadata on decoded transactions (such as MAC fields and detached
    /// authorization tokens) stays intact while the buffer holds only canonical wire bytes. A
    /// packed transaction encodes by copying its range of the buffer, so encoding the list
    /// reads one allocation instead of visiting every decoded value. The buffer holds exactly
    /// the encoded transactions. It stays alive while any of them does, or any value later
    /// decoded from one of them, so a transaction that outlives the rest keeps all of it alive.
    pub fn pack(transactions: &mut [Self]) {
        let size = transactions.iter().map(Self::payload_size).sum();
        let mut buffer = BytesMut::with_capacity(size);
        for transaction in transactions {
            transaction.write_payload(&mut buffer);
            transaction.pending = Some(buffer.split().freeze());
        }
    }

    /// Returns the size of the encoded signed transaction without the lazy length prefix.
    pub(crate) fn payload_size(&self) -> usize {
        if let Some(pending) = &self.pending {
            return pending.len();
        }
        self.get()
            .expect("lazy signed transaction must have a value")
            .encode_size()
    }

    /// Writes the encoded signed transaction without the lazy length prefix.
    fn write_payload(&self, buf: &mut impl BufMut) {
        if let Some(pending) = &self.pending {
            buf.put_slice(pending);
            return;
        }
        self.get()
            .expect("lazy signed transaction must have a value")
            .write(buf);
    }

    fn frame_size(&self) -> usize {
        self.payload_size() + self.approval.as_deref().map_or(0, Bytes::len)
    }
}

impl<H> Read for LazySignedTransaction<H>
where
    H: Hasher,
{
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        let len = usize::read_cfg(buf, &RangeCfg::new(0..=Self::MAX_MAC_FRAME))?;
        let mac_size = SignedTransaction::<H>::MIN_SIZE;
        if len < mac_size || buf.remaining() < len {
            return Err(Error::EndOfBuffer);
        }
        let scheme = *buf.chunk().first().ok_or(Error::EndOfBuffer)?;
        let is_mac = TransactionPublicKey::is_mac_scheme(scheme);
        let valid_size = if is_mac {
            len == mac_size || len >= mac_size + MIN_PROOF_SIZE
        } else {
            (SignedTransaction::<H>::WOTS_MIN_SIZE..=SignedTransaction::<H>::MAX_SIZE)
                .contains(&len)
        };
        if !valid_size {
            return Err(Error::InvalidLength(len));
        }

        let mut pending = buf.take_owned::<Bytes>(len);
        let approval = (is_mac && len > mac_size).then(|| Arc::new(pending.split_off(mac_size)));
        Ok(Self {
            pending: Some(pending),
            value: Default::default(),
            approval,
        })
    }
}

impl<H> Write for LazySignedTransaction<H>
where
    H: Hasher,
{
    fn write(&self, buf: &mut impl BufMut) {
        self.frame_size().write(buf);
        self.write_payload(buf);
        if let Some(approval) = self.approval.as_deref() {
            buf.put_slice(approval);
        }
    }
}

impl<H> EncodeSize for LazySignedTransaction<H>
where
    H: Hasher,
{
    fn encode_size(&self) -> usize {
        let len = self.frame_size();
        len.encode_size() + len
    }
}

impl<H> PartialEq for LazySignedTransaction<H>
where
    H: Hasher,
    SignedTransaction<H>: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.approval == other.approval && self.get() == other.get()
    }
}

impl<H> Eq for LazySignedTransaction<H> where H: Hasher {}

impl<H> core::fmt::Debug for LazySignedTransaction<H>
where
    H: Hasher,
    SignedTransaction<H>: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.get().fmt(f)
    }
}

/// Materializes lazily-encoded signed transactions in parallel.
///
/// Returns `None` if any transaction fails to decode.
pub fn materialize_transaction_chunks<H, St>(
    strategy: &St,
    transactions: Vec<LazySignedTransaction<H>>,
) -> Option<Vec<SignedTransaction<H>>>
where
    H: Hasher,
    St: Strategy,
{
    strategy
        .map_collect_vec(transactions, LazySignedTransaction::into_value)
        .into_iter()
        .collect()
}

/// Forces a borrowed slice of lazily encoded signed transactions to decode in
/// parallel.
///
/// Returns `false` if any transaction fails to decode.
pub fn preload_transaction_slice<H, St>(
    transactions: &[LazySignedTransaction<H>],
    strategy: &St,
) -> bool
where
    H: Hasher,
    St: Strategy,
{
    strategy.fold(
        transactions,
        || true,
        |decoded, lazy| decoded && transaction_and_sender_decode(lazy),
        |left, right| left && right,
    )
}

/// Forces lazily encoded signed transactions to decode in parallel.
///
/// Returns the original lazy transactions after warming their cached decoded
/// values, or `None` if any transaction fails to decode.
pub fn preload_transaction_chunks<H, St>(
    transactions: Vec<LazySignedTransaction<H>>,
    strategy: &St,
) -> Option<Vec<LazySignedTransaction<H>>>
where
    H: Hasher,
    St: Strategy,
{
    preload_transaction_slice(&transactions, strategy).then_some(transactions)
}

/// Forces the lazy transaction to decode and its sender public key to parse, in
/// parallel with its caller. Returns `false` if decode fails or the sender is
/// not present.
fn transaction_and_sender_decode<H>(lazy: &LazySignedTransaction<H>) -> bool
where
    H: Hasher,
{
    let Some(transaction) = lazy.get() else {
        return false;
    };
    transaction.value().sender().is_some()
}

/// Requires a valid WOTS+C signature and opening on every transaction.
/// MAC transactions make the batch fail.
pub fn verify_transaction_batch<H: Hasher, St: Strategy>(
    namespace: &[u8],
    transactions: &[LazySignedTransaction<H>],
    strategy: &St,
) -> bool {
    verify_signatures(
        namespace,
        transactions,
        LazySignedTransaction::get,
        strategy,
    )
}

/// Requires a valid WOTS+C signature and opening on every decoded transaction.
/// MAC transactions make the batch fail.
pub fn verify_transactions<H: Hasher, St: Strategy>(
    namespace: &[u8],
    transactions: &[SignedTransaction<H>],
    strategy: &St,
) -> bool {
    verify_signatures(namespace, transactions, |tx| Some(tx), strategy)
}

#[cfg(test)]
mod test {
    use crate::{
        LazySignedTransaction, Sealable, Sealed, SignedTransaction, Transaction,
        TransactionPublicKey, Wallet, epoch::PrivateKey, signed::Signable,
    };
    use bytes::Bytes;
    use commonware_codec::{
        Copying, DecodeExt as _, Encode as _, EncodeSize as _, FixedSize as _, ReadExt as _,
        Write as _,
    };
    use commonware_cryptography::{Hasher, Signer, Verifier as _, blake3};
    use commonware_cryptography_blake3::Blake3;
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use core::num::NonZeroU64;

    const NAMESPACE: &[u8] = b"test namespace";

    #[derive(Debug)]
    struct MockValue([u8; 4]);

    impl Sealable for MockValue {
        type SealDigest = blake3::Digest;

        fn seal<H: Hasher<Digest = Self::SealDigest>>(
            self,
            hasher: &mut H,
        ) -> crate::Sealed<Self, H> {
            hasher.update(&self.0);
            let digest = crate::finalize_in_place(hasher);
            Sealed::new_unchecked(self, digest)
        }
    }

    #[test]
    fn signed_verify_works_for_slh_dsa() {
        let hasher = &mut Blake3::default();
        let private_key = PrivateKey::random(test_rng());
        let signed = MockValue([1, 2, 3, 4]).seal_and_sign(&private_key, NAMESPACE, hasher);

        assert!(signed.verify(NAMESPACE, &private_key.public_key()));
    }

    #[test]
    fn signed_into_inner_returns_sealed() {
        let hasher = &mut Blake3::default();
        let private_key = PrivateKey::random(test_rng());
        let signed = MockValue([9, 10, 11, 12]).seal_and_sign(&private_key, NAMESPACE, hasher);

        let seal = *signed.message_digest();
        let sealed = signed.into_inner();

        assert_eq!(*sealed.seal(), seal);
        assert_eq!(sealed.0, [9, 10, 11, 12]);
    }

    #[test]
    fn wrong_namespace_fails_verification() {
        let hasher = &mut Blake3::default();
        let private_key = PrivateKey::random(test_rng());
        let signed = MockValue([1, 2, 3, 4]).seal_and_sign(&private_key, NAMESPACE, hasher);

        assert!(!signed.verify(b"wrong namespace", &private_key.public_key()));
        assert!(
            private_key.public_key().verify(
                NAMESPACE,
                signed.message_digest().as_ref(),
                signed
                    .signature()
                    .expect("locally created signatures must decode")
            )
        );
    }

    #[test]
    fn signed_transaction_exposes_sender_public_key() {
        let [signed, other] = lazy_signed_view_fixtures();
        assert!(signed.value().sender().is_some());
        let lazy = [
            LazySignedTransaction::new(signed),
            LazySignedTransaction::new(other),
        ];
        assert!(super::verify_transaction_batch(
            crate::TRANSACTION_NAMESPACE,
            &lazy,
            &Sequential
        ));
        assert!(!super::verify_transaction_batch(
            b"wrong",
            &lazy,
            &Sequential
        ));
    }

    #[test]
    fn wots_verifiers_reject_original_and_local_mac() {
        use crate::{
            AccountKey, TRANSACTION_NAMESPACE, verify_transaction_batch, verify_transactions,
        };
        use commonware_utils::Participant;

        let [wallet_tx, _] = lazy_signed_view_fixtures();
        for sender in [
            TransactionPublicKey::x25519([7; 32].into()),
            TransactionPublicKey::local_mac([8; 32].into(), Participant::new(49)),
        ] {
            let tx = Transaction::mac(sender, AccountKey::from([9; 32]), NonZeroU64::MIN, 0);
            let mac = SignedTransaction::new_mac(tx.seal(&mut Blake3::default()));
            assert!(!mac.verify_signature(TRANSACTION_NAMESPACE));
            assert!(!verify_transactions(
                TRANSACTION_NAMESPACE,
                std::slice::from_ref(&mac),
                &Sequential,
            ));
            let batch = [wallet_tx.clone(), mac];
            assert!(!verify_transactions(
                TRANSACTION_NAMESPACE,
                &batch,
                &Sequential
            ));

            let lazy = batch.map(|tx| lazy_signed_view_read(&tx.encode()).unwrap());
            assert!(super::preload_transaction_slice(&lazy, &Sequential));
            assert!(lazy[1].get().unwrap().is_mac());
            assert!(!verify_transaction_batch(
                TRANSACTION_NAMESPACE,
                &lazy,
                &Sequential
            ));
        }
    }

    #[test]
    fn preload_transaction_chunks_forces_nested_signature_inputs() {
        let hasher = &mut Blake3::default();
        let private_key = Wallet::new([42; 32]);
        let public_key = private_key.public_key();
        let signed = Transaction::new(
            public_key.clone(),
            public_key,
            NonZeroU64::new(1).expect("test value should be non-zero"),
        )
        .seal_and_sign(&private_key, NAMESPACE, hasher)
        .unwrap();

        let mut transaction = Vec::with_capacity(signed.encode_size());
        signed.write(&mut transaction);
        transaction[..TransactionPublicKey::SIZE].copy_from_slice(&invalid_public_key_bytes());

        let mut encoded = Vec::with_capacity(transaction.len().encode_size() + transaction.len());
        transaction.len().write(&mut encoded);
        encoded.extend_from_slice(&transaction);

        let lazy = LazySignedTransaction::<Blake3>::read(&mut Bytes::from(encoded))
            .expect("outer transaction should decode");
        assert!(
            lazy.get().is_some(),
            "outer transaction decode should defer sender validation"
        );

        assert!(
            super::preload_transaction_chunks(vec![lazy], &Sequential).is_none(),
            "preload must force the nested sender public key"
        );
    }

    #[test]
    fn lazy_signed_transaction_exposes_pending_bytes_without_materializing() {
        let hasher = &mut Blake3::default();
        let private_key = Wallet::new([42; 32]);
        let public_key = private_key.public_key();
        let signed = Transaction::new(
            public_key.clone(),
            public_key,
            NonZeroU64::new(1).expect("test value should be non-zero"),
        )
        .seal_and_sign(&private_key, NAMESPACE, hasher)
        .unwrap();

        let mut transaction = Vec::with_capacity(signed.encode_size());
        signed.write(&mut transaction);
        transaction[0] = u8::MAX;

        let mut encoded = Vec::with_capacity(transaction.len().encode_size() + transaction.len());
        transaction.len().write(&mut encoded);
        encoded.extend_from_slice(&transaction);

        let lazy = LazySignedTransaction::<Blake3>::read(&mut Bytes::from(encoded))
            .expect("outer transaction should decode");

        assert_eq!(lazy.encoded_signed_transaction().as_ref(), transaction);
        assert!(
            lazy.get()
                .expect("signed transaction should decode while sender stays lazy")
                .value()
                .sender()
                .is_none(),
            "nested sender decode should still fail after reading pending bytes"
        );
    }

    fn lazy_signed_view_fixtures() -> [SignedTransaction<Blake3>; 2] {
        let wallet = Wallet::new([7; 32]);
        [0, crate::SLOT_COUNT as u64].map(|position| {
            wallet
                .sign_reserved(position, crate::AccountKey::from([1; 32]), NonZeroU64::MIN)
                .unwrap()
        })
    }

    // An empty payment keeps the frame length valid while failing the inner decoder.
    fn clear_payment_value(payload: &mut [u8]) {
        let end = payload.len() - crate::TransactionSignature::SIZE;
        payload[end - u64::SIZE..end].fill(0);
    }

    /// Reads a lazy transaction from `payload` behind its length prefix,
    /// deferring decoding of the payload itself.
    fn lazy_signed_view_read(
        payload: &[u8],
    ) -> Result<LazySignedTransaction<Blake3>, commonware_codec::Error> {
        let mut encoded = Vec::new();
        payload.len().write(&mut encoded);
        encoded.extend_from_slice(payload);
        LazySignedTransaction::read(&mut Bytes::from(encoded))
    }

    #[test]
    fn lazy_signed_view_matches_owned_cursor() {
        for transaction in lazy_signed_view_fixtures() {
            // Decode the same payload eagerly and lazily.
            let payload = transaction.encode();
            let expected = SignedTransaction::<Blake3>::decode(payload.clone()).unwrap();
            let lazy = lazy_signed_view_read(&payload).unwrap();

            // The lazy value matches the eager one, and its pending bytes stay
            // intact after decoding and re-encode to the same payload.
            assert_eq!(lazy.encoded_signed_transaction(), payload);
            assert_eq!(lazy.get(), Some(&expected));
            assert_eq!(lazy.encoded_signed_transaction(), payload);
            assert_eq!(lazy.get().unwrap().encode(), payload);
        }
    }

    #[test]
    fn lazy_signed_view_defers_invalid_sender() {
        for transaction in lazy_signed_view_fixtures() {
            // Replace the sender with bytes that are not a valid public key.
            // Sender parsing is deferred, so the transaction still decodes.
            let mut payload = transaction.encode().to_vec();
            payload[..TransactionPublicKey::SIZE].copy_from_slice(&invalid_public_key_bytes());
            let expected =
                SignedTransaction::<Blake3>::decode(Bytes::copy_from_slice(&payload)).unwrap();
            let lazy = lazy_signed_view_read(&payload).unwrap();

            // Both decoders accept the transaction and report no sender, and
            // the lazy value preserves the original bytes.
            assert!(expected.value().sender().is_none());
            assert!(lazy.get().unwrap().value().sender().is_none());
            assert_eq!(lazy.get().unwrap().encode().as_ref(), payload);
            assert_eq!(lazy.encoded_signed_transaction().as_ref(), payload);
        }
    }

    #[test]
    fn lazy_signed_view_rejects_truncation_and_trailing_data() {
        for transaction in lazy_signed_view_fixtures() {
            // Every strict prefix fails eager decoding, and any prefix the
            // length-prefixed read accepts fails to decode lazily.
            let payload = transaction.encode();
            for end in 0..payload.len() {
                let truncated = &payload[..end];
                assert!(
                    SignedTransaction::<Blake3>::decode(Bytes::copy_from_slice(truncated)).is_err()
                );
                if let Ok(lazy) = lazy_signed_view_read(truncated) {
                    assert!(
                        lazy.get().is_none(),
                        "truncation at {end} must fail lazy decoding"
                    );
                }
            }

            // One trailing byte fails both decoders.
            let mut trailing = payload.to_vec();
            trailing.push(0);
            assert!(matches!(
                SignedTransaction::<Blake3>::decode(Bytes::copy_from_slice(&trailing)),
                Err(commonware_codec::Error::ExtraData(1))
            ));
            if trailing.len() > SignedTransaction::<Blake3>::MAX_SIZE {
                assert!(matches!(
                    lazy_signed_view_read(&trailing),
                    Err(commonware_codec::Error::InvalidLength(_))
                ));
            } else {
                assert!(lazy_signed_view_read(&trailing).unwrap().get().is_none());
            }

            // A zero transfer value fails both decoders.
            let mut zero_value = payload.to_vec();
            clear_payment_value(&mut zero_value);
            assert!(
                SignedTransaction::<Blake3>::decode(Bytes::copy_from_slice(&zero_value)).is_err()
            );
            assert!(lazy_signed_view_read(&zero_value).unwrap().get().is_none());
        }
    }

    #[test]
    fn lazy_signed_view_shares_success_and_failure_cache() {
        for transaction in lazy_signed_view_fixtures() {
            for valid in [true, false] {
                let mut payload = transaction.encode().to_vec();
                if !valid {
                    clear_payment_value(&mut payload);
                }

                // A clone shares the undecoded cache slot with the original.
                let lazy = lazy_signed_view_read(&payload).unwrap();
                let cloned = lazy.clone();
                assert!(std::sync::Arc::ptr_eq(&lazy.value, &cloned.value));
                assert!(lazy.value.get().is_none());

                // Concurrent decodes through both handles observe one outcome,
                // and a success yields the same decoded value.
                std::thread::scope(|scope| {
                    let first = scope.spawn(|| lazy.get());
                    let second = scope.spawn(|| cloned.get());
                    match (first.join().unwrap(), second.join().unwrap()) {
                        (Some(first), Some(second)) => {
                            assert!(valid);
                            assert!(std::ptr::eq(first, second));
                        }
                        (None, None) => assert!(!valid),
                        _ => panic!("handles sharing a cache must observe one outcome"),
                    }
                });

                // The shared slot keeps the outcome for later reads.
                assert_eq!(lazy.value.get().unwrap().is_some(), valid);
                assert_eq!(cloned.get().is_some(), valid);
            }
        }
    }

    #[test]
    fn lazy_signed_view_sender_survives_outer_drop() {
        for transaction in lazy_signed_view_fixtures() {
            let expected_sender = transaction.value().sender().unwrap().clone();
            let payload = transaction.encode();

            // Materializing a sole or shared lazy value and then dropping every
            // other handle leaves the owned sender and encoding intact.
            for shared in [false, true] {
                let lazy = lazy_signed_view_read(&payload).unwrap();
                let cloned = shared.then(|| lazy.clone());
                let owned = lazy.into_value().unwrap();
                drop(cloned);
                assert_eq!(owned.value().sender(), Some(&expected_sender));
                assert_eq!(owned.encode(), payload);
            }
        }
    }

    #[test]
    fn decoded_transactions_encode_to_the_bytes_they_were_read_from() {
        for transaction in lazy_signed_view_fixtures() {
            // Replace each byte of the payload with every other value. This reaches the scheme
            // byte, the transfer value, the signing slot and the initial payment keys.
            let payload = transaction.encode();
            let mut accepted = 0;
            for position in 0..payload.len() {
                let mut mutated = payload.to_vec();
                for byte in 0..=u8::MAX {
                    mutated[position] = byte;

                    // Any payload the decoder accepts is the only encoding of its value.
                    let Ok(decoded) = SignedTransaction::<Blake3>::decode(Copying(&mutated)) else {
                        continue;
                    };
                    accepted += 1;
                    assert_eq!(
                        decoded.encode().as_ref(),
                        mutated,
                        "byte {byte} at {position} must decode to a value that encodes back"
                    );
                }
            }
            assert!(accepted > payload.len());
        }
    }

    #[test]
    fn packed_transactions_encode_from_one_buffer_without_changing_a_byte() {
        // Pack short and long payments as decoded values, valid bytes and malformed bytes.
        let mut transactions = Vec::new();
        for transaction in lazy_signed_view_fixtures() {
            let payload = transaction.encode();
            let mut undecodable = payload.to_vec();
            clear_payment_value(&mut undecodable);
            transactions.push(LazySignedTransaction::new(transaction));
            transactions.push(lazy_signed_view_read(&payload).unwrap());
            transactions.push(lazy_signed_view_read(&undecodable).unwrap());
        }

        // Record what every transaction encodes to and where the decoded values live. None of
        // this decodes a deferred transaction.
        let payloads: Vec<_> = transactions
            .iter()
            .map(LazySignedTransaction::encoded_signed_transaction)
            .collect();
        let encoded = transactions.encode();
        let values: Vec<_> = transactions
            .iter()
            .step_by(3)
            .map(|transaction| core::ptr::from_ref(transaction.get().unwrap()))
            .collect();
        let unpacked = transactions.clone();

        // Pack twice. The second pass moves encodings that already share a buffer.
        for _ in 0..2 {
            LazySignedTransaction::pack(&mut transactions);

            // Packing changes no encoding, and the encodings lie back to back in one buffer,
            // in order.
            assert_eq!(transactions.encode(), encoded);
            assert_eq!(transactions.encode_size(), encoded.len());
            let packed: Vec<_> = transactions
                .iter()
                .map(LazySignedTransaction::encoded_signed_transaction)
                .collect();
            assert_eq!(packed, payloads);
            for pair in packed.windows(2) {
                assert_eq!(pair[0].as_ptr_range().end, pair[1].as_ptr());
            }
        }
        assert_eq!(unpacked.encode(), encoded);

        // Every decoded value stays where it was and encodes to the packed bytes. A deferred
        // transaction decodes from the packed bytes to the same value, or still fails to.
        for ((chunk, payload), value) in transactions.chunks(3).zip(payloads.chunks(3)).zip(values)
        {
            let decoded = chunk[0].get().unwrap();
            assert!(core::ptr::eq(decoded, value));
            assert_eq!(decoded.encode(), payload[0]);
            assert_eq!(chunk[1].get(), Some(decoded));
            assert!(chunk[2].get().is_none());
        }

        // Nothing but the transactions and the values decoded from them keeps the buffer
        // alive. The clones share those values.
        let last = transactions.pop().unwrap().encoded_signed_transaction();
        assert!(!last.is_unique());
        drop((transactions, unpacked));
        assert!(last.is_unique());

        // An empty list packs to nothing.
        LazySignedTransaction::<Blake3>::pack(&mut []);
    }

    #[test]
    fn packed_coded_mac_transactions_keep_fields_locally_through_filter_and_reorder() {
        use commonware_codec::DecodeRangeExt as _;
        use commonware_utils::Participant;
        use constantinople_auth::{PrivateKey as ChannelSecret, Tags};

        let make_tags = |seed: u8, bits: u32| {
            let mut tags = Tags::with_capacity(bits, 3);
            for slot in 0..3 {
                let key = ChannelSecret::from([seed.wrapping_add(slot); 32]);
                let shared = key.with_validator(b"pack-test", &key.public_key()).unwrap();
                let tag = shared
                    .tag
                    .tag(Participant::new(u32::from(slot)), &[seed; 32], bits);
                tags.push(&tag);
            }
            tags
        };
        let make_mac = |local: bool, nonce: u64, tags: Tags| {
            let sender = if local {
                TransactionPublicKey::local_mac([3; 32].into(), Participant::new(7))
            } else {
                TransactionPublicKey::x25519([3; 32].into())
            };
            let tx = Transaction::mac(
                sender,
                crate::AccountKey::from([4; 32]),
                NonZeroU64::MIN,
                nonce,
            );
            SignedTransaction::new_mac(tx.seal(&mut Blake3::default())).with_mac_fields(tags)
        };

        let [wots_tx, _] = lazy_signed_view_fixtures();
        let tags0 = make_tags(0x11, 21);
        let tags1 = make_tags(0x22, 96);
        let tags2 = make_tags(0x33, 96);
        let mut mempool = vec![
            LazySignedTransaction::new(make_mac(false, 0, tags0.clone())),
            LazySignedTransaction::new(make_mac(true, 1, tags1)),
            LazySignedTransaction::new(wots_tx),
            LazySignedTransaction::new(make_mac(true, 2, tags2.clone())),
        ];
        let ptr0 = core::ptr::from_ref(mempool[0].get().unwrap().mac_fields().unwrap());
        let ptr2 = core::ptr::from_ref(mempool[3].get().unwrap().mac_fields().unwrap());

        // First pack (mempool admission): canonical 81-byte MAC payloads + 1-byte frame.
        LazySignedTransaction::pack(&mut mempool);
        for &index in &[0usize, 1, 3] {
            assert!(!mempool[index].has_approval());
            assert_eq!(mempool[index].encoded_signed_transaction().len(), 81);
            assert_eq!(mempool[index].encode_size(), 82);
            assert_eq!(mempool[index].encode()[0], 81);
        }
        let first_packed: Vec<_> = mempool
            .iter()
            .map(LazySignedTransaction::encoded_signed_transaction)
            .collect();
        for pair in first_packed.windows(2) {
            assert_eq!(pair[0].as_ptr_range().end, pair[1].as_ptr());
        }

        // Proposer filters out row 1, reorders rows [3, 2, 0], and repacks.
        let mut proposed = vec![mempool[3].clone(), mempool[2].clone(), mempool[0].clone()];
        drop(mempool);
        LazySignedTransaction::pack(&mut proposed);

        let repacked: Vec<_> = proposed
            .iter()
            .map(LazySignedTransaction::encoded_signed_transaction)
            .collect();
        for pair in repacked.windows(2) {
            assert_eq!(pair[0].as_ptr_range().end, pair[1].as_ptr());
        }
        // Surviving MAC rows keep the exact Arc-backed Tags allocation in memory.
        let kept2 = proposed[0].get().unwrap().mac_fields().unwrap();
        let kept0 = proposed[2].get().unwrap().mac_fields().unwrap();
        assert_eq!(kept2, &tags2);
        assert_eq!(kept0, &tags0);
        assert!(core::ptr::eq(kept2, ptr2));
        assert!(core::ptr::eq(kept0, ptr0));
        assert!(proposed[1].get().unwrap().mac_fields().is_none());
        assert_eq!(
            proposed[0].clone().into_value().unwrap().mac_fields(),
            Some(&tags2)
        );
        assert_eq!(
            proposed[2].clone().into_value().unwrap().mac_fields(),
            Some(&tags0)
        );

        // Wire round trip preserves canonical bytes and equality, never private fields.
        let wire = proposed.encode();
        let decoded =
            Vec::<LazySignedTransaction<Blake3>>::decode_range(wire.clone(), 0..=3).unwrap();
        assert_eq!(decoded.encode(), wire);
        assert_eq!(decoded, proposed);
        assert_eq!(format!("{decoded:?}"), format!("{proposed:?}"));
        for row in &decoded {
            assert!(!row.has_approval());
            assert!(row.get().unwrap().mac_fields().is_none());
        }
        assert_eq!(decoded[0].encoded_signed_transaction().len(), 81);
        assert_eq!(decoded[2].encoded_signed_transaction().len(), 81);
    }

    fn invalid_public_key_bytes() -> [u8; TransactionPublicKey::SIZE] {
        (0u8..=u8::MAX)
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
            .expect("test should find invalid public key bytes")
    }
}
