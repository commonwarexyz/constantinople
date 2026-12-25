//! Block references expand to the original individually signed bytes.
//! A block never needs an earlier block or a wallet database to decode.

use super::*;
use crate::{AccountKey, SLOT_COUNT, TransactionSignature};
use commonware_codec::{RangeCfg, varint::UInt};

type Address = [u8; AccountKey::SIZE];
type Key = [u8; 16];

// The low two bits retain the standalone transaction kind. Resets keep their full form.
//
//     7       6       5       4       3 2       1 0
//   amount   gen    current   to      from      kind
//
// A sender can be literal, a reference plus label, or the preceding payer
// and label with either an explicit or consecutive signing position.
const KIND: u8 = 3;
const ADDRESS: u8 = 4;
const PAYER: u8 = 8;
const CONSECUTIVE: u8 = 12;
const DESTINATION: u8 = 16;
const CURRENT: u8 = 32;
const GENERATION: u8 = 64;
const AMOUNT: u8 = 128;
const WITNESS: usize = AccountKey::SIZE + 16;
const SIG: usize = TransactionSignature::SIZE;

// Even the shortest payment carries a tag, successor, recipient reference and signature.
pub(crate) const MIN_FRAME: usize = 1 + 16 + 2 + SIG;

// References use the first two address bytes. A collision overwrites
// one slot, so even adversarial prefixes cost one lookup per address.
#[derive(Default)]
struct Addresses(Vec<Address>);

impl Addresses {
    const SLOTS: usize = 1 << 14;

    fn slot(prefix: &[u8]) -> usize {
        usize::from(u16::from_le_bytes([prefix[0], prefix[1]])) & (Self::SLOTS - 1)
    }

    fn contains(&self, address: &Address) -> bool {
        self.0
            .get(Self::slot(address))
            .is_some_and(|entry| entry == address && *entry != [0; 32])
    }

    fn insert(&mut self, address: Address) {
        self.0[Self::slot(&address)] = address;
    }

    fn read(&self, buf: &mut impl Buf) -> Result<Address, Error> {
        let prefix = <[u8; 2]>::read(buf)?;
        self.0
            .get(Self::slot(&prefix))
            .copied()
            .filter(|address| address[..2] == prefix && *address != [0; 32])
            .ok_or(Error::Invalid("Block", "unknown address reference"))
    }
}

struct Previous {
    payer: [u8; WITNESS],
    position: u64,
    amount: u64,
    generation: u64,
}

#[derive(Default)]
struct History {
    addresses: Addresses,
    previous: Option<Previous>,
    heads: [Option<Key>; SLOT_COUNT],
    cursor: usize,
}

// All offsets below refer to the standalone signed bytes.
struct Payment<'a> {
    kind: u8,
    generation: u64,
    position: u64,
    amount: u64,
    payer: &'a [u8; WITNESS],
    keys: &'a [u8],
    recipient: &'a Address,
    signature: &'a [u8],
}

impl<'a> Payment<'a> {
    // Only the standalone writer and the checked frame reader supply these bytes.
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let kind = bytes[0];
        if kind > 1 {
            return None;
        }
        let mut integers = Copying(&bytes[1..]);
        let generation = if kind == 0 {
            UInt::<u64>::read(&mut integers).unwrap().0
        } else {
            0
        };
        let position = UInt::<u64>::read(&mut integers).unwrap().0;
        let amount = UInt::<u64>::read(&mut integers).unwrap().0;
        Some(Self::fields(kind, generation, position, amount, integers.0))
    }

    fn fields(kind: u8, generation: u64, position: u64, amount: u64, payload: &'a [u8]) -> Self {
        let (payer, tail) = payload.split_first_chunk::<WITNESS>().unwrap();
        let (tail, signature) = tail.split_at(tail.len() - SIG);
        let (keys, recipient) = tail.split_last_chunk::<32>().unwrap();
        Self {
            kind,
            generation,
            position,
            amount,
            payer,
            keys,
            recipient,
            signature,
        }
    }

    fn encoded_size(&self, tag: u8, full: usize) -> usize {
        let mut n = full;
        if tag & GENERATION != 0 {
            n -= UInt(self.generation).encode_size();
        }
        if tag & AMOUNT != 0 {
            n -= UInt(self.amount).encode_size();
        }
        n -= match tag & CONSECUTIVE {
            ADDRESS => 30,
            PAYER => WITNESS,
            CONSECUTIVE => WITNESS + UInt(self.position).encode_size(),
            _ => 0,
        };
        if tag & CURRENT != 0 {
            n -= 16;
        }
        if tag & DESTINATION != 0 {
            n -= 30;
        }
        n
    }

    fn write(&self, tag: u8, buf: &mut impl BufMut) {
        tag.write(buf);
        if self.kind == 0 && tag & GENERATION == 0 {
            UInt(self.generation).write(buf);
        }
        if tag & CONSECUTIVE != CONSECUTIVE {
            UInt(self.position).write(buf);
        }
        if tag & AMOUNT == 0 {
            UInt(self.amount).write(buf);
        }
        match tag & CONSECUTIVE {
            0 => buf.put_slice(self.payer),
            ADDRESS => {
                buf.put_slice(&self.payer[..2]);
                buf.put_slice(&self.payer[32..]);
            }
            _ => {}
        }
        buf.put_slice(if tag & CURRENT == 0 {
            self.keys
        } else {
            &self.keys[16..]
        });
        buf.put_slice(if tag & DESTINATION == 0 {
            self.recipient
        } else {
            &self.recipient[..2]
        });
        buf.put_slice(self.signature);
    }
}

impl History {
    fn new(count: usize) -> Self {
        let mut state = Self::default();
        if count > 1 {
            state.addresses.0 = vec![[0; 32]; Addresses::SLOTS];
        }
        state
    }

    fn reset(&mut self) {
        self.previous = None;
        self.heads.fill(None);
    }

    // Always publish both endpoints after choosing the tag. In particular a
    // payer and a recipient with the same prefix see the same prior entry.
    fn observe(&mut self, tx: &Payment<'_>) -> u8 {
        let mut tag = tx.kind;
        let sender = tx.payer.first_chunk::<32>().unwrap();
        if let Some(prev) = &self.previous {
            if prev.payer == *tx.payer {
                tag |= if prev.position.checked_add(1) == Some(tx.position) {
                    CONSECUTIVE
                } else {
                    PAYER
                };
            }
            if tx.kind == 0 && tx.generation == 0 && prev.generation == 0 {
                tag |= GENERATION;
            }
            if tx.amount == prev.amount {
                tag |= AMOUNT;
            }
        }
        if tag & PAYER == 0 && self.addresses.contains(sender) {
            tag |= ADDRESS;
        }
        if self.addresses.contains(tx.recipient) {
            tag |= DESTINATION;
        }
        if !self.addresses.0.is_empty() {
            self.addresses.insert(*sender);
            self.addresses.insert(*tx.recipient);
        }

        // Only byte equality permits the substitution. A skipped slot or
        // reordered payment can always carry its full current key.
        let slot = &mut self.heads[self.cursor];
        if slot.is_some_and(|key| key == tx.keys[..16]) {
            tag |= CURRENT;
        }
        *slot = Some(tx.keys[16..32].try_into().unwrap());
        self.cursor = (self.cursor + 1) % SLOT_COUNT;
        self.previous = Some(Previous {
            payer: *tx.payer,
            position: tx.position,
            amount: tx.amount,
            generation: tx.generation,
        });
        tag
    }

    fn read<H: Hasher>(
        &mut self,
        buf: &mut impl Buf,
        expanded: &mut BytesMut,
    ) -> Result<LazySignedTransaction<H>, Error> {
        let tag = *buf.chunk().first().ok_or(Error::EndOfBuffer)?;
        let kind = tag & KIND;
        if kind >= 2 {
            self.reset();
            return LazySignedTransaction::read(buf);
        }
        buf.advance(1);

        // Resolve integers only from an immediately preceding payment.
        let prev = || {
            self.previous
                .as_ref()
                .ok_or(Error::Invalid("Block", "missing previous payment"))
        };
        let generation = if kind == 1 {
            0
        } else if tag & GENERATION != 0 {
            prev()?.generation
        } else {
            UInt::<u64>::read(buf)?.0
        };
        let position = if tag & CONSECUTIVE == CONSECUTIVE {
            prev()?
                .position
                .checked_add(1)
                .ok_or(Error::Invalid("Block", "position overflow"))?
        } else {
            UInt::<u64>::read(buf)?.0
        };
        let amount = if tag & AMOUNT != 0 {
            prev()?.amount
        } else {
            UInt::<u64>::read(buf)?.0
        };

        // Rebuild one standalone signed frame, including every witness byte.
        if expanded.capacity() < SignedTransaction::<H>::MAX_SIZE {
            expanded.reserve(
                (buf.remaining() / MIN_FRAME + 1).min(512) * SignedTransaction::<H>::MAX_SIZE,
            );
        }
        kind.write(expanded);
        if kind == 0 {
            UInt(generation).write(expanded);
        }
        UInt(position).write(expanded);
        UInt(amount).write(expanded);
        let prefix = expanded.len();
        match tag & CONSECUTIVE {
            0 => expanded.put_slice(&<[u8; WITNESS]>::read(buf)?),
            ADDRESS => {
                expanded.put_slice(&self.addresses.read(buf)?);
                expanded.put_slice(&Key::read(buf)?);
            }
            _ => expanded.put_slice(&prev()?.payer),
        }
        let mut take = 32 + usize::from(kind) * SLOT_COUNT * 16;
        if tag & CURRENT != 0 {
            expanded.put_slice(
                &self.heads[self.cursor].ok_or(Error::Invalid("Block", "missing successor"))?,
            );
            take -= 16;
        }
        if buf.remaining() < take + SIG {
            return Err(Error::EndOfBuffer);
        }
        expanded.put(bytes::Buf::take(&mut *buf, take));
        if tag & DESTINATION != 0 {
            expanded.put_slice(&self.addresses.read(buf)?);
        } else {
            expanded.put_slice(&Address::read(buf)?);
        }
        if buf.remaining() < SIG {
            return Err(Error::EndOfBuffer);
        }
        expanded.put(bytes::Buf::take(buf, SIG));

        // The standalone reader validates the generation and signing position.
        // Recompute the canonical tag so literals cannot replace references.
        let bytes = expanded.split().freeze();
        if Transaction::<H::Digest>::signed_size(Copying(&bytes))? != bytes.len() {
            return Err(Error::Invalid("Block", "bad expanded length"));
        }
        let tx = Payment::fields(kind, generation, position, amount, &bytes[prefix..]);
        if self.observe(&tx) != tag {
            return Err(Error::Invalid("Block", "noncanonical payment"));
        }
        Ok(LazySignedTransaction::deferred(bytes))
    }
}

impl<H: Hasher> LazySignedTransaction<H> {
    fn with_payload<T>(&self, f: impl FnOnce(&[u8]) -> T) -> T {
        match &self.pending {
            Some(bytes) => f(bytes),
            None => f(&self.encoded_signed_transaction()),
        }
    }

    /// Count the longest prefix that fits at a block boundary, excluding the count.
    ///
    /// Earlier entries can only add reference opportunities. Once an address
    /// slot is written here, its contents no longer depend on previous entries.
    pub fn block_prefix(body: &[Self], budget: usize) -> (usize, usize) {
        let mut state = History::new(body.len());
        let mut total = 0;
        for (index, frame) in body.iter().enumerate() {
            let len = frame.with_payload(|bytes| match Payment::parse(bytes) {
                None => {
                    state.reset();
                    bytes.len()
                }
                Some(tx) => tx.encoded_size(state.observe(&tx), bytes.len()),
            });
            if len > budget - total {
                return (index, total);
            }
            total += len;
        }
        (body.len(), total)
    }

    /// Signed payload bytes in proposal order, excluding the count.
    pub fn block_bytes(body: &[Self]) -> usize {
        Self::block_prefix(body, usize::MAX).1
    }

    pub(crate) fn write_body(body: &[Self], buf: &mut impl BufMut) {
        body.len().write(buf);
        let mut state = History::new(body.len());
        for tx in body {
            tx.with_payload(|bytes| match Payment::parse(bytes) {
                None => {
                    state.reset();
                    buf.put_slice(bytes);
                }
                Some(tx) => tx.write(state.observe(&tx), buf),
            });
        }
    }

    pub(crate) fn read_body(buf: &mut impl Buf, cfg: &RangeCfg<usize>) -> Result<Vec<Self>, Error> {
        let count = usize::read_cfg(buf, cfg)?;
        if count > buf.remaining() / MIN_FRAME {
            return Err(Error::EndOfBuffer);
        }
        let mut body = Vec::with_capacity(count);
        let mut state = History::new(count);
        let mut expanded = BytesMut::new();
        for _ in 0..count {
            body.push(state.read::<H>(buf, &mut expanded)?);
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TRANSACTION_NAMESPACE, Wallet, verify_transaction_batch};
    use commonware_cryptography_blake3::Blake3;
    use commonware_parallel::Sequential;
    use core::num::NonZeroU64;

    type Frame = LazySignedTransaction<Blake3>;

    fn encode(body: &[Frame]) -> Vec<u8> {
        let mut bytes = Vec::new();
        Frame::write_body(body, &mut bytes);
        assert_eq!(
            bytes.len(),
            body.len().encode_size() + Frame::block_bytes(body)
        );
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Vec<Frame>, Error> {
        let mut src = Copying(bytes);
        let body = Frame::read_body(&mut src, &(..=1024).into())?;
        if !src.0.is_empty() {
            return Err(Error::Invalid("Block", "trailing bytes"));
        }
        Ok(body)
    }

    #[test]
    fn packed_collision_and_slot_reuse() {
        // Both payees map to the same slot and have the same two-byte prefix.
        let w = Wallet::new([212; 32]);
        let mut a = [14; 32];
        let x = AccountKey::from(a);
        a[31] ^= 1;
        let y = AccountKey::from(a);
        let mut body: Vec<_> = (0..24)
            .map(|p| {
                let payee = if matches!(p, 1 | 2) { y } else { x };
                Frame::new(w.sign_reserved(p, payee, NonZeroU64::MIN).unwrap())
            })
            .collect();
        Frame::pack(&mut body);
        let encoded = encode(&body);
        let starts: Vec<_> = (0..body.len())
            .map(|i| 1 + Frame::block_bytes(&body[..i]))
            .collect();
        assert_eq!(encoded[starts[1]] & DESTINATION, 0);
        assert_ne!(encoded[starts[2]] & DESTINATION, 0);
        assert_eq!(encoded[starts[3]] & DESTINATION, 0);
        assert_ne!(encoded[starts[8]] & CURRENT, 0);
        assert_eq!(starts[17] - starts[16], MIN_FRAME);

        // Restoring the original frame must preserve every signed byte.
        let restored = decode(&encoded).unwrap();
        assert!(restored.iter().all(Frame::is_pending));
        assert_eq!(restored.encode(), body.encode());
        assert!(verify_transaction_batch(
            TRANSACTION_NAMESPACE,
            &restored,
            &Sequential
        ));
        assert_eq!(encode(&restored), encoded);

        // Replacing a required reference by the exact literal is noncanonical.
        let mut alternative = encoded.clone();
        alternative[starts[2]] ^= DESTINATION;
        let i = starts[3] - SIG - 2;
        alternative.splice(i..i + 2, a);
        assert!(decode(&alternative).is_err());

        // A damaged signature remains independently detectable.
        let mut damaged = encoded.clone();
        damaged[starts[17] - 1] ^= 1;
        let parsed = decode(&damaged).unwrap();
        assert!(!verify_transaction_batch(
            TRANSACTION_NAMESPACE,
            &parsed,
            &Sequential
        ));

        // A skipped signing position cannot borrow the wrong slot's commitment.
        body.remove(11);
        let sparse = encode(&body);
        assert_eq!(sparse[1 + Frame::block_bytes(&body[..11])] & CURRENT, 0);
        assert_eq!(decode(&sparse).unwrap().encode(), body.encode());
    }

    #[test]
    fn packed_rejects_missing_and_aliased_references() {
        let w = Wallet::new([13; 32]);
        let dest = AccountKey::from([7; 32]);
        let a = Frame::new(w.sign_reserved(8, dest, NonZeroU64::MAX).unwrap());
        let b = Frame::new(w.sign_reserved(9, dest, NonZeroU64::MAX).unwrap());
        let body = vec![a, b];
        let bytes = encode(&body);
        let second = 1 + body[0].encode_size();
        assert_eq!(
            bytes[second],
            CONSECUTIVE | AMOUNT | DESTINATION | GENERATION
        );
        assert_eq!(decode(&bytes).unwrap().encode(), body.encode());
        for flag in [
            PAYER,
            CONSECUTIVE,
            CURRENT,
            AMOUNT,
            GENERATION,
            ADDRESS,
            DESTINATION,
        ] {
            let mut orphan = bytes.clone();
            orphan[1] |= flag;
            assert!(decode(&orphan).is_err());
        }

        // Matching the slot alone cannot authorize a different prefix.
        let mut alias = bytes.clone();
        alias[bytes.len() - SIG - 1] ^= 0x40;
        assert!(decode(&alias).is_err());

        // Every byte is required, including the last signature.
        for i in 0..bytes.len() {
            assert!(decode(&bytes[..i]).is_err());
        }
    }

    #[test]
    fn packed_budget_survives_cuts_filters_and_recovery() {
        // Mix a held opening, a later slot reuse, a reset and a restored wallet.
        let w = Wallet::new([17; 32]);
        let z = Wallet::new([19; 32]);
        let mut all: Vec<_> = (0..33)
            .map(|p| {
                Frame::new(
                    w.sign_reserved(
                        p,
                        z.public_key(),
                        NonZeroU64::new(if p % 3 == 0 { 128 } else { 1 }).unwrap(),
                    )
                    .unwrap(),
                )
            })
            .collect();
        let delayed = all.remove(0);
        all.insert(7, delayed);
        all.insert(
            16,
            Frame::new(z.sign_reserved(2, w.public_key(), NonZeroU64::MAX).unwrap()),
        );
        all.push(Frame::new(w.reset().unwrap()));
        let restored = Wallet::restore([17; 32], 1);
        all.push(Frame::new(
            restored
                .sign_reserved(0, z.public_key(), NonZeroU64::MIN)
                .unwrap(),
        ));
        Frame::pack(&mut all);

        // A split loses references across the cut. Filtering must still fit.
        let budget = Frame::block_bytes(&all);
        for cut in 0..=all.len() {
            let (left, right) = all.split_at(cut);
            let room = Frame::block_bytes(left);
            assert_eq!(Frame::block_prefix(&all, room), (cut, room));
            if room != 0 {
                assert_eq!(Frame::block_prefix(&all, room - 1).0, cut - 1);
            }
            assert!(budget <= room + Frame::block_bytes(right));
            for part in [left, right] {
                let wire = encode(part);
                assert_eq!(decode(&wire).unwrap().encode(), part.to_vec().encode());
            }
            if !right.is_empty() {
                let mut retained = all.clone();
                retained.remove(cut);
                assert!(Frame::block_bytes(&retained) <= budget);
                assert_eq!(
                    decode(&encode(&retained)).unwrap().encode(),
                    retained.encode()
                );
            }
        }
    }
}
