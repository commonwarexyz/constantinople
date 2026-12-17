//! WOTS+C transfers. A sender commits to a tree of one-time public keys.
//!
//! The signing slot is independent of the payment nonce. Dropping a request burns a
//! key without creating a gap in the account's nonce window.
//!
//! ```text
//!   (label, slot, signature, transfer digest) -> one-time key
//!   (label, one-time key) + path at slot     -> account root
//! ```

use crate::SignedTransaction;
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, FixedSize, Read, ReadExt, ReadRangeExt, Write};
use commonware_cryptography::{Blake3, Hasher, Secret, blake3::Digest};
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
    sync::atomic::{AtomicU32, Ordering},
};

const SCHEME: u8 = 2;
const MAX_HEIGHT: u8 = 24;
type Key = PreparedKey<WotsCBlake3W16>;
type OneTimeSignature = Signature<WotsCBlake3W16>;

/// Scheme byte followed by the BLAKE3 MMR root of the wallet.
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

/// A wallet has exactly one leaf for every signing slot.
pub struct Wallet {
    seed: Secret<[u8; 32]>,
    label: Label,
    tree: Mem<mmr::Family, Digest>,
    public_key: TransactionPublicKey,
    next: AtomicU32,
}

impl Wallet {
    /// Derives a wallet with `2^height` keys. Use a fresh, secret seed for each wallet.
    /// After a restart, resume at the first slot that has never been reserved.
    pub fn restore(seed: [u8; 32], height: u8, next: u32) -> Option<Self> {
        if height > MAX_HEIGHT || next > 1 << height {
            return None;
        }

        // Bind the tree dimensions to the key material, including for a one-leaf wallet.
        let seed = Blake3::hash(&[b"constantinople/wallet/w16/v1", &[height], &seed]).0;
        let label = *Blake3::hash(&[b"constantinople/wallet/label", &seed])
            .first_chunk()
            .expect("digest contains a label");
        let hasher = qmdb::hasher::<Blake3>();
        let mut tree = Mem::new();
        let mut batch = tree.new_batch();
        for slot in 0..1u64 << height {
            let key = Key::public_key_only(&seed, label, slot);
            batch = batch.add(&hasher, &leaf(label, &key));
        }
        tree.apply_batch(&batch.merkleize(&tree, &hasher)).ok()?;
        let public_key = TransactionPublicKey::from_root(tree.root(&hasher, 0).ok()?);
        Some(Self {
            seed: Secret::new(seed),
            label,
            tree,
            public_key,
            next: AtomicU32::new(next),
        })
    }

    pub fn public_key(&self) -> TransactionPublicKey {
        self.public_key.clone()
    }

    pub fn remaining(&self) -> u32 {
        self.tree.leaves().as_u64() as u32 - self.next.load(Ordering::Relaxed)
    }

    /// Signs from a fresh, process-local wallet. Persistent wallets must reserve on disk first.
    pub fn sign(&self, namespace: &[u8], message: &[u8]) -> Option<TransactionSignature> {
        let slot = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (u64::from(n) < self.tree.leaves().as_u64()).then_some(n + 1)
            })
            .ok()?;
        Some(self.spend(slot, namespace, message))
    }

    /// Signs only after the caller has durably advanced the wallet past `slot`.
    /// A reservation lost to a crash or overtaken by another tab stays spent.
    pub fn sign_reserved(
        &self,
        slot: u32,
        namespace: &[u8],
        message: &[u8],
    ) -> Option<TransactionSignature> {
        if u64::from(slot) >= self.tree.leaves().as_u64()
            || self.next.fetch_max(slot + 1, Ordering::Relaxed) > slot
        {
            return None;
        }
        Some(self.spend(slot, namespace, message))
    }

    fn spend(&self, slot: u32, namespace: &[u8], message: &[u8]) -> TransactionSignature {
        let proof = self
            .tree
            .proof(&qmdb::hasher::<Blake3>(), Location::new(slot.into()), 0)
            .expect("reserved wallet leaf exists");
        let signature = self
            .seed
            .expose(|seed| Key::sign_stateless(seed, self.label, slot.into(), namespace, message));
        TransactionSignature {
            slot,
            label: self.label,
            signature,
            siblings: proof.digests,
        }
    }
}

fn leaf(label: Label, key: &[u8]) -> Digest {
    Blake3::hash(&[b"constantinople/wallet/leaf/w16/v1", &label, key])
}

/// A WOTS+C signature and an opening of the signing leaf in the sender's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionSignature {
    slot: u32,
    label: Label,
    signature: OneTimeSignature,
    siblings: Vec<Digest>,
}

impl TransactionSignature {
    /// Slot, label, one-time signature and the one-byte path length.
    pub const MIN_SIZE: usize = u32::SIZE + Label::SIZE + OneTimeSignature::SIZE + 1;
    pub const MAX_SIZE: usize = Self::MIN_SIZE + MAX_HEIGHT as usize * Digest::SIZE;

    pub fn verify(&self, sender: &TransactionPublicKey, namespace: &[u8], message: &[u8]) -> bool {
        let Some(key) =
            self.signature
                .recover_public_key(self.label, self.slot.into(), namespace, message)
        else {
            return false;
        };
        let proof = Proof::<mmr::Family, _> {
            leaves: Location::new(1 << self.siblings.len()),
            inactive_peaks: 0,
            digests: self.siblings.clone(),
        };
        proof.verify_element_inclusion(
            &qmdb::hasher::<Blake3>(),
            Location::new(self.slot.into()),
            &leaf(self.label, &key),
            &sender.root(),
        )
    }
}

impl Write for TransactionSignature {
    fn write(&self, buf: &mut impl BufMut) {
        self.slot.write(buf);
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
        let slot = u32::read(buf)?;
        let label = Label::read(buf)?;
        let signature = OneTimeSignature::read(buf)?;
        let siblings = Vec::<Digest>::read_range(buf, ..=usize::from(MAX_HEIGHT))?;
        if slot >= 1 << siblings.len() {
            return Err(Error::Invalid(
                "TransactionSignature",
                "slot outside wallet tree",
            ));
        }
        Ok(Self {
            slot,
            label,
            signature,
            siblings,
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
        |valid, tx| {
            valid
                && get(tx).is_some_and(|tx| {
                    tx.value().sender().is_some_and(|sender| {
                        tx.signature()
                            .verify(sender, namespace, tx.message_digest().as_ref())
                    })
                })
        },
        |left, right| left && right,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};

    #[test]
    fn reserved_slots_survive_a_gap_and_exhaustion() {
        let wallet = Wallet::restore([7; 32], 2, 0).unwrap();
        let sender = wallet.public_key();
        let signature = wallet.sign_reserved(1, b"tx", b"a").unwrap();
        assert!(signature.verify(&sender, b"tx", b"a"));
        assert!(!signature.verify(&sender, b"tx", b"b"));
        assert!(!signature.verify(&sender, b"other", b"a"));
        assert!(wallet.sign_reserved(1, b"tx", b"b").is_none());
        assert!(wallet.sign_reserved(0, b"tx", b"b").is_none());

        // A crash after reserving slot two loses it. Only slot three remains.
        let wallet = Wallet::restore([7; 32], 2, 3).unwrap();
        assert!(wallet.sign_reserved(2, b"tx", b"b").is_none());
        let signature = wallet.sign(b"tx", b"c").unwrap();
        assert!(signature.verify(&sender, b"tx", b"c"));
        assert_eq!(wallet.remaining(), 0);
        assert!(wallet.sign(b"tx", b"d").is_none());
        assert!(wallet.sign_reserved(u32::MAX, b"tx", b"d").is_none());
    }

    #[test]
    fn authenticates_the_position_label_path_and_sender() {
        let wallet = Wallet::restore([8; 32], 2, 0).unwrap();
        let sender = wallet.public_key();
        let signature = wallet.sign(b"tx", b"transfer").unwrap();
        let encoded = signature.encode();
        assert_eq!(
            TransactionSignature::decode(encoded.clone()).unwrap(),
            signature
        );
        for byte in [3, 4, 20, encoded.len() - 1] {
            let mut changed = encoded.to_vec();
            changed[byte] ^= 1;
            let changed = TransactionSignature::decode(changed).unwrap();
            assert!(!changed.verify(&sender, b"tx", b"transfer"));
        }
        let mut other = signature.clone();
        other.slot = 4;
        assert!(TransactionSignature::decode(other.encode()).is_err());
        other
            .siblings
            .resize(usize::from(MAX_HEIGHT) + 1, Digest([0; 32]));
        assert!(TransactionSignature::decode(other.encode()).is_err());
        let stranger = Wallet::restore([9; 32], 2, 0).unwrap();
        assert!(!signature.verify(&stranger.public_key(), b"tx", b"transfer"));
    }
}
