//! Local admission for MAC transactions in a fixed committee.
//!
//! An issuer shares one root with each proposer, independent of account count.
//! A wallet receives a credential per issuer and computes both branches at
//! every position. The proposer knows one branch at each position. The XOR of
//! both branches lets it reconstruct and check a checksum without learning the
//! missing branch on any other message. Only the XOR goes to the voter.
//!
//! This is the ordinary 20-bit projected profile. The sorted validator keys
//! identify one deployment and credential generation. Replacing a root or
//! losing the durable decisions in [`store`] requires a new generation.

mod code;
mod enrollment;
mod hash;
pub mod store;

use crate::{PublicKey, SharedKey, Submission, Tag, Tags, submission::local_mac};
use bytes::BufMut;
use commonware_codec::{Buf, Error, FixedSize, Read, ReadExt, Write};
use commonware_utils::Participant;
pub use enrollment::{MAX_ENROLL, Reply, Request};
use hash::Frame;
use rand::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical transaction width reserved by the fixed branch label.
pub const MESSAGE_BYTES: usize = 82;
/// Number of voters in the fixed profile.
pub const VALIDATORS: usize = 50;
/// Reports used in the authentication decision.
pub const QUORUM: usize = 41;
/// Maximum contribution of a single voter.
pub const CAP: u8 = 19;
/// Sum of scores required to authenticate a transaction.
pub const THRESHOLD: u32 = 226;
/// Size of a private voter field (X).
pub const COLUMN_BITS: u32 = 96;
/// Size of a proposer field (X followed by the 32-bit checksum Y).
pub const UPLOAD_BITS: u32 = 128;

const FAULTS: usize = VALIDATORS - QUORUM;
const SELECTOR_BITS: usize = 20;
const BASIS_DOMAIN: &[u8; 33] = b"constantinople local-mac v1 basis";
const XOF_GROUP: usize = 16 * blake3::BLOCK_LEN / 32;
type Word = [u8; 32];

/// Commits to the deployment's immutable roster in consensus participant order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Network(Word);

impl Network {
    /// Requires 50 distinct consensus keys in ascending order, with distinct
    /// channel keys. Generate fresh keys for every deployment.
    pub fn new(roster: &[([u8; 32], PublicKey)]) -> Option<Self> {
        if roster.len() != VALIDATORS || !roster.windows(2).all(|pair| pair[0].0 < pair[1].0) {
            return None;
        }
        let mut h = blake3::Hasher::new_derive_key("constantinople local-mac v1 roster");
        for (index, (identity, channel)) in roster.iter().enumerate() {
            if roster[..index].iter().any(|(_, key)| key == channel) {
                return None;
            }
            h.update(identity).update(channel.as_ref());
        }
        Some(Self(*h.finalize().as_bytes()))
    }

    /// Digest of this fixed deployment.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// One node's private setup. Each ordered pair has an independent root, known
/// only to that issuer and proposer. The issuer's mask root stays private.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NodeKeys {
    mask: Word,
    outgoing: [Word; VALIDATORS],
    incoming: [Word; VALIDATORS],
}

impl NodeKeys {
    /// Generate in consensus order at the trusted deployment boundary.
    /// Deliver each entry only to its intended primary.
    pub fn generate(rng: &mut impl CryptoRng) -> Vec<Self> {
        let mut keys = Vec::with_capacity(VALIDATORS);
        for _ in 0..VALIDATORS {
            let mut entry = Self {
                mask: [0; 32],
                outgoing: [[0; 32]; VALIDATORS],
                incoming: [[0; 32]; VALIDATORS],
            };
            rng.fill_bytes(&mut entry.mask);
            rng.fill_bytes(entry.outgoing.as_flattened_mut());
            keys.push(entry);
        }
        for issuer in 0..VALIDATORS {
            for proposer in 0..VALIDATORS {
                keys[proposer].incoming[issuer] = keys[issuer].outgoing[proposer];
            }
        }
        keys
    }
}

impl FixedSize for NodeKeys {
    const SIZE: usize = (1 + 2 * VALIDATORS) * 32;
}

impl Write for NodeKeys {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.mask);
        buf.put_slice(self.outgoing.as_flattened());
        buf.put_slice(self.incoming.as_flattened());
    }
}

impl Read for NodeKeys {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        if buf.remaining() < Self::SIZE {
            return Err(Error::EndOfBuffer);
        }
        let mut keys = Self {
            mask: Word::read(buf)?,
            outgoing: [[0; 32]; VALIDATORS],
            incoming: [[0; 32]; VALIDATORS],
        };
        buf.copy_to_slice(keys.outgoing.as_flattened_mut());
        buf.copy_to_slice(keys.incoming.as_flattened_mut());
        Ok(keys)
    }
}

/// The 20 masked basis words C and one offset b issued privately to a wallet.
/// Every branch input is a linear projection of these words.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Credential([[u8; 32]; SELECTOR_BITS + 1]);

impl FixedSize for Credential {
    const SIZE: usize = (SELECTOR_BITS + 1) * 32;
}

impl Write for Credential {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.0.as_flattened());
    }
}

impl Read for Credential {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        if buf.remaining() < Self::SIZE {
            return Err(Error::EndOfBuffer);
        }
        let mut credential = Self([[0; 32]; SELECTOR_BITS + 1]);
        buf.copy_to_slice(credential.0.as_flattened_mut());
        Ok(credential)
    }
}

/// The context shared by the issuer and its designated proposer.
struct Context {
    network: Network,
    proposer: Participant,
    user: PublicKey,
}

impl Context {
    fn expand(&self, key: &Word, domain: &[u8], issuer: usize) -> blake3::Hasher {
        let mut h = blake3::Hasher::new_keyed(key);
        h.update(domain)
            .update(self.network.as_bytes())
            .update(&[issuer as u8, self.proposer.get() as u8])
            .update(self.user.as_ref());
        h
    }

    /// Both parties reproduce the same A and 20 independent choice bits s.
    fn basis(&self, root: &Word, issuer: usize, words: &mut [Word]) -> u32 {
        let mut output = self.expand(root, BASIS_DOMAIN, issuer).finalize_xof();
        output.fill(words.as_flattened_mut());
        let mut bytes = [0; 4];
        if let Some(next) = words.get(SELECTOR_BITS) {
            // The selector always starts at byte 640, even when the XOF
            // computed a wider prefix in one vectorized call.
            bytes.copy_from_slice(&next[..4]);
        } else {
            output.fill(&mut bytes);
        }
        u32::from_le_bytes(bytes) & ((1 << SELECTOR_BITS) - 1)
    }
}

/// A primary's local admission, enrollment and voter capabilities.
pub struct Node {
    network: Network,
    me: Participant,
    keys: NodeKeys,
    // One secret chaining value per issuer, shared across accounts.
    basis: Zeroizing<[[u32; 8]; VALIDATORS]>,
}

impl Node {
    /// Bind private setup to a primary in the deployment roster.
    pub fn new(network: Network, me: Participant, keys: NodeKeys) -> Self {
        let i = usize::from(me);
        assert!(i < VALIDATORS);
        assert!(
            keys.incoming[i] == keys.outgoing[i],
            "wrong local MAC key assignment"
        );
        let mut basis = Zeroizing::new([[0; 8]; VALIDATORS]);
        for (cv, root) in basis.iter_mut().zip(&keys.incoming) {
            *cv = hash::basis_prefix(root, &network);
        }
        Self {
            network,
            me,
            keys,
            basis,
        }
    }

    /// The local participant in consensus order.
    pub const fn me(&self) -> Participant {
        self.me
    }

    /// The network served by this primary.
    pub const fn network(&self) -> Network {
        self.network
    }

    fn credential(&self, proposer: Participant, user: PublicKey) -> Credential {
        let context = Context {
            network: self.network,
            proposer,
            user,
        };
        let issuer = usize::from(self.me);
        let mut credential = Credential([[0; 32]; SELECTOR_BITS + 1]);
        let (words, mask) = credential.0.split_at_mut(SELECTOR_BITS);
        let s = context.basis(&self.keys.outgoing[usize::from(proposer)], issuer, words);
        mask[0] = *context
            .expand(&self.keys.mask, b"constantinople local-mac v1 mask", issuer)
            .finalize()
            .as_bytes();
        // C_k = A_k XOR (s_k * b). Never select memory using the secret s.
        for (k, word) in words.iter_mut().enumerate() {
            let selected = 0u8.wrapping_sub(((s >> k) & 1) as u8);
            for (out, b) in word.iter_mut().zip(mask[0]) {
                *out ^= b & selected;
            }
        }
        credential
    }

    /// Check the complete upload. Only the aggregate result may leave this
    /// proposer, and only after the authenticated row is committed to the log.
    pub fn screen(&self, user: PublicKey, message: &[u8], fields: &Tags) -> bool {
        if fields.bits() != UPLOAD_BITS || fields.len() != VALIDATORS {
            return false;
        }
        let context = Context {
            network: self.network,
            proposer: self.me,
            user,
        };
        let Some(mut frame) = Frame::new(&context, message) else {
            return false;
        };
        // Pad the 644-byte output to whole 64-byte blocks. A full group is
        // faster on the 16-way Unix x86-64 backend.
        let mut scratch = Zeroizing::new([[0; 32]; XOF_GROUP]);
        let count = if cfg!(all(unix, target_arch = "x86_64"))
            && blake3::platform::Platform::detect().simd_degree() == 16
        {
            XOF_GROUP
        } else {
            SELECTOR_BITS + 2
        };
        let words = &mut scratch[..count];
        let mut tail = hash::basis_tail(&context);
        let mut failures = 0;
        for (issuer, field) in fields.as_bytes().as_chunks::<16>().0.iter().enumerate() {
            tail[1] = issuer as u8;
            let s = frame.basis(&self.basis[issuer], &tail, words);
            let choices = code::choices(s);
            let known = frame.known(issuer, &words[..SELECTOR_BITS], choices);
            let packed = u128::from_le_bytes(*field);
            let y = (packed >> COLUMN_BITS) as u32;
            let spread = u128::from(choices) * (1 + (1 << 32) + (1 << 64));
            // The selected branch is u_0 XOR (D & X), in each of the three planes.
            let expected = code::checksum(known ^ (packed & spread));
            failures += usize::from(expected != y);
        }
        failures <= FAULTS
    }

    /// Recompute the wallet's X and score the rank of its difference from
    /// the proposed field. Call only for this account's designated proposer.
    pub fn score(&self, proposer: Participant, user: PublicKey, message: &[u8], x: &Tag) -> u8 {
        if usize::from(proposer) >= VALIDATORS {
            return 0;
        }
        let context = Context {
            network: self.network,
            proposer,
            user,
        };
        let Some(mut frame) = Frame::new(&context, message) else {
            return 0;
        };
        let credential = self.credential(proposer, user);
        let (u0, u1) = frame.both(usize::from(self.me), &credential);
        let mut bytes = [0; 16];
        bytes[..12].copy_from_slice(&x.x());
        code::score(u0 ^ u1 ^ u128::from_le_bytes(bytes))
    }
}

/// A stateless signer. Credentials and account identity are fixed for this generation.
pub struct Wallet {
    context: Context,
    credentials: Vec<Credential>,
}

impl Wallet {
    /// Credentials must be in participant order for the designated proposer.
    pub fn new(
        network: Network,
        proposer: Participant,
        user: PublicKey,
        credentials: Vec<Credential>,
    ) -> Self {
        assert!(usize::from(proposer) < VALIDATORS);
        assert_eq!(credentials.len(), VALIDATORS);
        Self {
            context: Context {
                network,
                proposer,
                user,
            },
            credentials,
        }
    }

    /// Authenticate the canonical transaction bytes and seal the complete
    /// upload under the proposer's channel key.
    pub fn submit<T>(
        &self,
        key: &SharedKey,
        transaction: T,
        message: &[u8],
        digest: &[u8],
    ) -> Submission<T> {
        let mut frame =
            Frame::new(&self.context, message).expect("transaction exceeds fixed frame");
        let mut authenticator = Tags::with_capacity(UPLOAD_BITS, VALIDATORS);
        for (issuer, credential) in self.credentials.iter().enumerate() {
            let (u0, u1) = frame.both(issuer, credential);
            authenticator.push(&Tag::local(u0 ^ u1, code::checksum(u0)));
        }
        let proposer = self.context.proposer;
        let mac = local_mac(
            &key.channel,
            self.context.network,
            proposer,
            digest,
            &authenticator,
        );
        Submission {
            proposer,
            transaction,
            authenticator,
            mac,
        }
    }
}

#[cfg(test)]
mod tests;
