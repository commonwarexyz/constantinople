//! Account model for the Constantinople chain.

use crate::{
    KeyUse, SLOT_COUNT, TransactionPublicKey,
    auth::{Keys, Update},
};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write};
use commonware_formatting::hex;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::ops::Deref;
use derive_more::{Debug, Display};

/// Default starting balance for accounts that have not been written yet.
pub const DEFAULT_ACCOUNT_BALANCE: u64 = 100;

const ACCOUNT_KEY_SIZE: usize = 32;

/// The initial wallet commitment stays the payment address across rotations.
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

/// The next one-time key for one payment slot. The maximum step is exhausted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(any(feature = "arbitrary", test), derive(arbitrary::Arbitrary))]
pub struct SlotHead {
    pub step: u32,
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
    pub label: [u8; 16],
    pub recovery: [u8; 16],
    pub slots: [SlotHead; SLOT_COUNT],
}

impl SigningState {
    pub const INITIAL: Self = Self {
        generation: 0,
        recovery: [0; 16],
        label: [0; 16],
        slots: [SlotHead {
            step: 0,
            public_key: [0; 16],
        }; SLOT_COUNT],
    };

    pub(crate) fn install(generation: u64, keys: &Keys) -> Self {
        Self {
            generation,
            label: keys.label,
            recovery: keys.recovery,
            slots: keys.payments.map(|public_key| SlotHead {
                step: 0,
                public_key,
            }),
        }
    }

    /// Apply a signature-checked key change. Only the first payment initializes its siblings.
    ///
    /// ```text
    /// pay 3, pay 0   -> [P8, P1, P2, P11, P4, P5, P6, P7]
    /// pay 0, pay 3   -> [P8, P1, P2, P11, P4, P5, P6, P7]
    /// ```
    pub fn apply(&mut self, key: &KeyUse) -> bool {
        if !key.valid() || key.generation != self.generation {
            return false;
        }

        // A reset always installs keys. Only generation zero can be uninitialized.
        let uninitialized = self.generation == 0
            && (key.step() == 0 || key.is_reset())
            && self.slots.iter().all(|slot| slot.step == 0);
        if !uninitialized && self.label != key.label {
            return false;
        }
        match &key.update {
            Update::Reset(reset) => {
                if !uninitialized && self.recovery != key.current {
                    return false;
                }
                *self = Self::install(self.generation + 1, &reset.keys);
            }
            Update::Payment { next, .. } => {
                let head = self.slots[key.slot()];
                if key.step() != u64::from(head.step) {
                    return false;
                }
                if uninitialized {
                    let Some(keys) = key.opening() else {
                        return false;
                    };
                    *self = Self::install(0, &keys);
                } else if head.public_key != key.current {
                    return false;
                }

                // The signed position excludes the exhausted step.
                self.slots[key.slot()] = SlotHead {
                    step: head.step + 1,
                    public_key: *next,
                };
            }
        }
        true
    }
}

impl FixedSize for SigningState {
    const SIZE: usize = u64::SIZE + 2 * 16 + SLOT_COUNT * (u32::SIZE + 16);
}

impl Write for SigningState {
    fn write(&self, buf: &mut impl BufMut) {
        self.generation.write(buf);
        self.label.write(buf);
        self.recovery.write(buf);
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
            label: <[u8; 16]>::read(buf)?,
            recovery: <[u8; 16]>::read(buf)?,
            ..Self::INITIAL
        };
        for head in &mut state.slots {
            head.step = u32::read(buf)?;
            head.public_key = <[u8; 16]>::read(buf)?;
        }
        Ok(state)
    }
}

/// An account, as represented in the state of the chain.
#[derive(Debug, Display, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(any(feature = "arbitrary", test), derive(arbitrary::Arbitrary))]
#[display("Account {{ balance: {}, tx_count: {} }}", balance, tx_count)]
pub struct Account {
    /// The balance of the account, which is the amount of tokens that the
    /// account holds.
    pub balance: u64,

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

            tx_count: 0,
            signing: SigningState::INITIAL,
        }
    }
}

impl FixedSize for Account {
    const SIZE: usize = u64::SIZE + u64::SIZE + SigningState::SIZE;
}

impl Write for Account {
    fn write(&self, buf: &mut impl BufMut) {
        self.balance.write(buf);

        self.tx_count.write(buf);
        self.signing.write(buf);
    }
}

impl Read for Account {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            balance: u64::read(buf)?,

            tx_count: u64::read(buf)?,
            signing: SigningState::read(buf)?,
        })
    }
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
        let wallet = crate::Wallet::new([6; 32]);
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

            tx_count: 11,
            signing: SigningState::INITIAL,
        };

        let mut buf = Vec::with_capacity(Account::SIZE);
        account.write(&mut buf);
        assert_eq!(buf.len(), Account::SIZE);
        assert_eq!(Account::SIZE, 216);
        assert_eq!(&buf[8..16], &11u64.to_be_bytes());

        let decoded = Account::decode(buf).expect("decoding should succeed");
        assert_eq!(decoded, account);
    }

    #[test]
    fn account_default_starts_funded() {
        assert_eq!(
            Account::default(),
            Account {
                balance: DEFAULT_ACCOUNT_BALANCE,

                tx_count: 0,
                signing: SigningState::INITIAL,
            }
        );
    }
}
