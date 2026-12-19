//! Account model for the Constantinople chain.

use crate::{KeyUse, SLOT_COUNT, TransactionPublicKey};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write};
use commonware_formatting::hex;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::ops::Deref;
use derive_more::{Debug, Display};

/// Default starting balance for accounts that have not been written yet.
pub const DEFAULT_ACCOUNT_BALANCE: u64 = 100;

/// Number of future nonce uses tracked on each account.
pub const NONCE_BITMAP_CAPACITY: u64 = u64::BITS as u64;

const ACCOUNT_KEY_SIZE: usize = 32;

/// The initial BLAKE3 tree root stays the payment address across rotations.
#[derive(Clone, Copy, PartialEq, Eq, Hash, FixedArray)]
#[fixed_array(infallible)]
pub struct AccountKey {
    bytes: [u8; ACCOUNT_KEY_SIZE],
}

impl Ord for AccountKey {
    #[inline]
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        FixedBytes::new(self.bytes).cmp(&FixedBytes::new(other.bytes))
    }
}

impl PartialOrd for AccountKey {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl AccountKey {
    pub fn from_public_key(public_key: &TransactionPublicKey) -> Self {
        Self::from(public_key.root().0)
    }

    pub fn from_public_key_bytes(bytes: &[u8]) -> Option<Self> {
        use commonware_codec::{Copying, DecodeExt};
        Some(Self::from_public_key(
            &TransactionPublicKey::decode(Copying(bytes)).ok()?,
        ))
    }
}

impl FixedSize for AccountKey {
    const SIZE: usize = ACCOUNT_KEY_SIZE;
}

impl Write for AccountKey {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.bytes);
    }
}

impl Read for AccountKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        if buf.remaining() < Self::SIZE {
            return Err(CodecError::EndOfBuffer);
        }

        let mut bytes = [0u8; ACCOUNT_KEY_SIZE];
        buf.copy_to_slice(&mut bytes);
        Ok(Self { bytes })
    }
}

impl AsRef<[u8]> for AccountKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Deref for AccountKey {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl core::fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", hex(&self.bytes))
    }
}

impl core::fmt::Display for AccountKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", hex(&self.bytes))
    }
}

impl Span for AccountKey {}
impl Array for AccountKey {}

/// Account nonce state.
#[derive(Debug, Display, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(any(feature = "arbitrary", test), derive(arbitrary::Arbitrary))]
#[display("Nonce {{ base: {}, bitmap: {} }}", base, bitmap)]
pub struct Nonce {
    /// The next nonce that has not been consumed by this account.
    pub base: u64,
    /// Used future nonces relative to [`Self::base`].
    ///
    /// Bit 0 records `base + 1`, and bit 63 records `base + 64`.
    pub bitmap: u64,
}

impl Nonce {
    /// Creates account nonce state from raw parts.
    pub const fn new(base: u64, bitmap: u64) -> Self {
        Self { base, bitmap }
    }

    /// Records a transaction nonce if it has not already been consumed.
    ///
    /// Nonces below [`Self::base`] are stale. Nonces inside the run-ahead
    /// window set a bitmap bit. Nonces beyond the window clear the bitmap and
    /// advance [`Self::base`] beyond the consumed transaction.
    pub fn consume(&mut self, nonce: u64) -> bool {
        let Some(next) = next_nonce_state(self.base, self.bitmap, nonce) else {
            return false;
        };

        *self = next;
        true
    }
}

impl FixedSize for Nonce {
    const SIZE: usize = u64::SIZE + u64::SIZE;
}

impl Write for Nonce {
    fn write(&self, buf: &mut impl BufMut) {
        self.base.write(buf);
        self.bitmap.write(buf);
    }
}

impl Read for Nonce {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            base: u64::read(buf)?,
            bitmap: u64::read(buf)?,
        })
    }
}

/// A zero step takes its commitment from the address via the first transaction's opening.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(any(feature = "arbitrary", test), derive(arbitrary::Arbitrary))]
pub struct SlotHead {
    pub step: u64,
    pub public_key: [u8; 16],
}

/// Independent slots allow transfers to land out of order.
///
/// ```text
/// slot 0    A0 --pay--> A1 --pay--> A2
/// slot 1    B0 ----pay----> B1
/// ```
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(any(feature = "arbitrary", test), derive(arbitrary::Arbitrary))]
pub struct SigningState {
    pub generation: u64,
    /// In generation zero the address itself authenticates the root.
    pub root: [u8; 32],
    /// All slot keys in this generation share the label authenticated by the first opening.
    pub label: [u8; 16],
    pub slots: [SlotHead; SLOT_COUNT],
}

impl SigningState {
    pub const INITIAL: Self = Self {
        generation: 0,
        root: [0; 32],
        label: [0; 16],
        slots: [SlotHead {
            step: 0,
            public_key: [0; 16],
        }; SLOT_COUNT],
    };

    /// A maintenance signature retires all outstanding keys without consuming a payment nonce.
    pub fn apply(&mut self, key: KeyUse, nonce: &mut Nonce, payment_nonce: Option<u64>) -> bool {
        if !key.valid() || key.generation != self.generation {
            return false;
        }

        // The signature verifier checks the initial root against the address.
        let authorized = self.generation == 0 || self.root == key.current;
        if key.is_reset() {
            if !authorized || payment_nonce.is_some() {
                return false;
            }
            *self = Self {
                generation: key.generation + 1,
                root: key.next,
                ..Self::INITIAL
            };
            return true;
        }

        // A first opening binds the label for all eight slots. The step determines whether
        // a slot is open, since every bit pattern is a valid label or public key.
        let label = key.label();
        if label != self.label && self.slots.iter().any(|slot| slot.step != 0) {
            return false;
        }
        let head = &mut self.slots[key.slot()];
        let valid = if head.step == 0 {
            authorized
        } else {
            head.public_key == key.current[label.len()..]
        };
        if !valid || key.step() != head.step || !payment_nonce.is_some_and(|n| nonce.consume(n)) {
            return false;
        }

        // Install the successor only after all checks, including nonce consumption, succeed.
        self.label = label;
        head.step += 1;
        head.public_key.copy_from_slice(&key.next[label.len()..]);
        true
    }
}

impl FixedSize for SigningState {
    const SIZE: usize = u64::SIZE + 32 + 16 + SLOT_COUNT * (u64::SIZE + 16);
}

impl Write for SigningState {
    fn write(&self, buf: &mut impl BufMut) {
        self.generation.write(buf);
        self.root.write(buf);
        self.label.write(buf);
        for head in &self.slots {
            head.step.write(buf);
            head.public_key.write(buf);
        }
    }
}

impl Read for SigningState {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let mut state = Self {
            generation: u64::read(buf)?,
            root: <[u8; 32]>::read(buf)?,
            label: <[u8; 16]>::read(buf)?,
            ..Self::INITIAL
        };
        for head in &mut state.slots {
            head.step = u64::read(buf)?;
            head.public_key = <[u8; 16]>::read(buf)?;
        }
        Ok(state)
    }
}

/// An account, as represented in the state of the chain.
#[derive(Debug, Display, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(any(feature = "arbitrary", test), derive(arbitrary::Arbitrary))]
#[display(
    "Account {{ balance: {}, nonce: {}, tx_count: {} }}",
    balance,
    nonce,
    tx_count
)]
pub struct Account {
    /// The balance of the account, which is the amount of tokens that the
    /// account holds.
    pub balance: u64,
    /// Consumed and run-ahead transaction nonce state.
    pub nonce: Nonce,
    /// Number of accepted transactions involving this account in either role.
    /// A transaction sent to the same account counts once.
    pub tx_count: u64,
    /// Next WOTS+C commitment for each independent slot.
    pub signing: SigningState,
}

impl Default for Account {
    fn default() -> Self {
        Self {
            balance: DEFAULT_ACCOUNT_BALANCE,
            nonce: Nonce::default(),
            tx_count: 0,
            signing: SigningState::INITIAL,
        }
    }
}

impl FixedSize for Account {
    const SIZE: usize = u64::SIZE + Nonce::SIZE + u64::SIZE + SigningState::SIZE;
}

impl Write for Account {
    fn write(&self, buf: &mut impl BufMut) {
        self.balance.write(buf);
        self.nonce.write(buf);
        self.tx_count.write(buf);
        self.signing.write(buf);
    }
}

impl Read for Account {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            balance: u64::read(buf)?,
            nonce: Nonce::read(buf)?,
            tx_count: u64::read(buf)?,
            signing: SigningState::read(buf)?,
        })
    }
}

fn next_nonce_state(base: u64, bitmap: u64, nonce: u64) -> Option<Nonce> {
    let next_used_nonce = nonce.checked_add(1)?;

    if nonce < base {
        return None;
    }

    let delta = nonce - base;
    if delta == 0 {
        return consume_current_nonce(base, bitmap);
    }

    if delta > NONCE_BITMAP_CAPACITY {
        return Some(Nonce::new(next_used_nonce, 0));
    }

    let bit = 1u64 << (delta - 1);
    if bitmap & bit != 0 {
        return None;
    }

    Some(Nonce::new(base, bitmap | bit))
}

fn consume_current_nonce(base: u64, bitmap: u64) -> Option<Nonce> {
    let mut advance = 1;
    while advance <= NONCE_BITMAP_CAPACITY {
        let bit = 1u64 << (advance - 1);
        if bitmap & bit == 0 {
            break;
        }
        advance += 1;
    }

    let nonce = base.checked_add(advance)?;
    let bitmap = if advance >= NONCE_BITMAP_CAPACITY {
        0
    } else {
        bitmap >> advance
    };
    Some(Nonce::new(nonce, bitmap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt, FixedSize};

    #[test]
    fn account_key_order_uses_the_first_differing_byte() {
        for i in 0..ACCOUNT_KEY_SIZE {
            let mut lower = [0xff; ACCOUNT_KEY_SIZE];
            let mut higher = lower;
            lower[i] = 0x7f;
            higher[i] = 0x80;
            higher[i + 1..].fill(0);

            let a = AccountKey::from(lower);
            let b = AccountKey::from(higher);
            assert_eq!(a.cmp(&b), lower.cmp(&higher));
            assert_eq!(b.partial_cmp(&a), higher.partial_cmp(&lower));
            assert_eq!(a.cmp(&a), core::cmp::Ordering::Equal);
        }
    }

    #[test]
    fn account_key_roundtrip_does_not_validate_public_key() {
        let mut raw = vec![0u8; AccountKey::SIZE];
        raw[0] = 1;

        let key = AccountKey::decode(Copying(&raw)).expect("account keys are raw bytes");

        assert_eq!(key.as_ref(), raw.as_slice());
    }

    #[test]
    fn account_key_uses_the_wallet_root() {
        let wallet = crate::Wallet::new([6; 32], 1).unwrap();
        let public_key = wallet.public_key();
        let key = AccountKey::from_public_key(&public_key);
        assert_eq!(key.as_ref(), public_key.root().as_ref());
        assert_eq!(AccountKey::from_public_key_bytes(&public_key), Some(key));
        assert_eq!(AccountKey::from_public_key_bytes(&public_key[1..]), None);
    }

    #[test]
    fn account_codec_roundtrip() {
        let account = Account {
            balance: 42,
            nonce: Nonce::new(7, 3),
            tx_count: 11,
            signing: SigningState::INITIAL,
        };

        let mut buf = Vec::with_capacity(Account::SIZE);
        account.write(&mut buf);
        assert_eq!(buf.len(), Account::SIZE);
        assert_eq!(Account::SIZE, 280);
        assert_eq!(&buf[24..32], &11u64.to_be_bytes());

        let decoded = Account::decode(buf).expect("decoding should succeed");
        assert_eq!(decoded, account);
    }

    #[test]
    fn account_default_starts_funded() {
        assert_eq!(
            Account::default(),
            Account {
                balance: DEFAULT_ACCOUNT_BALANCE,
                nonce: Nonce::default(),
                tx_count: 0,
                signing: SigningState::INITIAL,
            }
        );
    }

    #[test]
    fn nonce_records_run_ahead_value() {
        let mut nonce = Nonce::default();

        assert!(nonce.consume(2));
        assert_eq!(nonce, Nonce::new(0, 0b10));
    }

    #[test]
    fn nonce_compacts_contiguous_run_ahead() {
        let mut nonce = Nonce::default();

        assert!(nonce.consume(2));
        assert!(nonce.consume(0));
        assert_eq!(nonce, Nonce::new(1, 0b1));

        assert!(nonce.consume(1));
        assert_eq!(nonce, Nonce::new(3, 0));
    }

    #[test]
    fn nonce_rejects_duplicate_run_ahead() {
        let mut nonce = Nonce::default();

        assert!(nonce.consume(2));
        assert!(!nonce.consume(2));
        assert_eq!(nonce, Nonce::new(0, 0b10));
    }

    #[test]
    fn nonce_rejects_run_ahead_value_that_cannot_advance() {
        let mut nonce = Nonce::new(u64::MAX - 1, 0);

        assert!(!nonce.consume(u64::MAX));
        assert_eq!(nonce, Nonce::new(u64::MAX - 1, 0));
    }

    #[test]
    fn nonce_clears_bitmap_after_far_jump() {
        let mut nonce = Nonce::default();

        assert!(nonce.consume(2));
        assert!(nonce.consume(NONCE_BITMAP_CAPACITY + 1));
        assert_eq!(nonce, Nonce::new(NONCE_BITMAP_CAPACITY + 2, 0));
        assert!(!nonce.consume(NONCE_BITMAP_CAPACITY + 1));
    }
}
