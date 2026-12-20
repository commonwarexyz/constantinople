//! Batched evaluation of standard BLAKE3 over the full transaction.
//!
//! Each branch uses keyed BLAKE3 with the **public** network identifier as
//! the key. The first 128 input bytes are common to all 3,200 branches. Each
//! final 64-byte block carries the issuer, position, branch, and secret word.
//! The platform API lets the library hash 32 such endings in parallel. The
//! one-shot implementation in the tests defines the same byte layout.

use super::{
    BASIS_DOMAIN, Context, Credential, MESSAGE_BYTES, Network, SELECTOR_BITS, Word, code::ROWS,
};
use blake3::{IncrementCounter, platform::Platform};
use zeroize::Zeroize;

const CHUNK_START: u8 = 1;
const CHUNK_END: u8 = 2;
const ROOT: u8 = 8;
const KEYED_HASH: u8 = 16;

const _: () = assert!(46 + MESSAGE_BYTES == 128);

type Endings = [[u8; 64]; 32];

pub(super) struct Frame {
    platform: Platform,
    prefix: [u32; 8],
    // Reuse one set of final blocks across issuers, wiping it on drop.
    endings: Endings,
}

impl Drop for Frame {
    fn drop(&mut self) {
        self.endings.as_flattened_mut().zeroize();
    }
}

// The reference keyed XOF input is the 33-byte basis domain, network
// (32), issuer (1), proposer (1) and account (32). The first compression
// uses only deployment state. Keep Context::basis as the issuer's oracle.
pub(super) fn basis_prefix(root: &Word, network: &Network) -> [u32; 8] {
    let mut cv = std::array::from_fn(|i| {
        u32::from_le_bytes(root[4 * i..4 * i + 4].try_into().expect("four bytes"))
    });
    let mut block = [0u8; 64];
    block[..33].copy_from_slice(BASIS_DOMAIN);
    block[33..].copy_from_slice(&network.as_bytes()[..31]);
    Platform::detect().compress_in_place(&mut cv, &block, 64, 0, KEYED_HASH | CHUNK_START);
    cv
}

// The caller supplies the issuer byte immediately before evaluation.
pub(super) fn basis_tail(context: &Context) -> [u8; 64] {
    let mut tail = [0u8; 64];
    tail[0] = context.network.as_bytes()[31];
    tail[2] = context.proposer.get() as u8;
    tail[3..35].copy_from_slice(context.user.as_ref());
    tail
}

impl Frame {
    pub(super) fn basis(&self, prefix: &[u32; 8], tail: &[u8; 64], words: &mut [Word]) -> u32 {
        self.platform.xof_many(
            prefix,
            tail,
            35,
            0,
            KEYED_HASH | CHUNK_END | ROOT,
            words.as_flattened_mut(),
        );
        let bytes = words[SELECTOR_BITS][..4].try_into().expect("four bytes");
        u32::from_le_bytes(bytes) & ((1 << SELECTOR_BITS) - 1)
    }

    pub(super) fn new(context: &Context, message: &[u8]) -> Option<Self> {
        let mut bytes = [0; 128];
        bytes[..12].copy_from_slice(b"CT-LMAC-v1\0\0");
        bytes[12] = context.proposer.get() as u8;
        bytes[13] = message.len() as u8;
        bytes[14..46].copy_from_slice(context.user.as_ref());
        bytes[46..]
            .get_mut(..message.len())?
            .copy_from_slice(message);
        let platform = Platform::detect();
        let key = context.network.as_bytes();
        let mut prefix = std::array::from_fn(|i| {
            u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().expect("four bytes"))
        });
        let blocks = bytes.as_chunks::<64>().0;
        platform.compress_in_place(&mut prefix, &blocks[0], 64, 0, KEYED_HASH | CHUNK_START);
        platform.compress_in_place(&mut prefix, &blocks[1], 64, 0, KEYED_HASH);
        Some(Self {
            platform,
            prefix,
            endings: [[0; 64]; 32],
        })
    }

    /// G is public. The indices into the basis depend only on the fixed code.
    fn project(&mut self, issuer: usize, words: &[Word], choices: u32) {
        for (j, (end, mut row)) in self.endings.iter_mut().zip(ROWS).enumerate() {
            end[0] = issuer as u8;
            end[1] = j as u8;
            end[2] = ((choices >> j) & 1) as u8;
            let mut projected = [0u8; 32];
            while row != 0 {
                let word = &words[row.trailing_zeros() as usize];
                for (byte, source) in projected.iter_mut().zip(word) {
                    *byte ^= source;
                }
                row &= row - 1;
            }
            end[32..].copy_from_slice(&projected);
        }
    }

    /// The proposer knows word G_j A on branch (G s)_j.
    pub(super) fn known(&mut self, issuer: usize, words: &[Word], choices: u32) -> u128 {
        self.project(issuer, words, choices);
        self.finish()
    }

    /// Wallet and issuer know G_j C and G_j C XOR b.
    pub(super) fn both(&mut self, issuer: usize, credential: &Credential) -> (u128, u128) {
        let (words, mask) = credential.0.split_at(SELECTOR_BITS);
        self.project(issuer, words, 0);
        let first = self.finish();
        for end in self.endings.iter_mut() {
            end[2] = 1;
            for (byte, b) in end[32..].iter_mut().zip(&mask[0]) {
                *byte ^= b;
            }
        }
        (first, self.finish())
    }

    fn finish(&self) -> u128 {
        let mut output = [0; 32 * 32];
        self.platform.hash_many(
            &self.endings.each_ref(),
            &self.prefix,
            0,
            IncrementCounter::No,
            KEYED_HASH | CHUNK_END | ROOT,
            0,
            0,
            &mut output,
        );
        let mut planes = [0u32; 3];
        for (j, digest) in output.as_chunks::<32>().0.iter().enumerate() {
            for (t, plane) in planes.iter_mut().enumerate() {
                *plane |= u32::from((digest[0] >> t) & 1) << j;
            }
        }
        u128::from(planes[0]) | (u128::from(planes[1]) << 32) | (u128::from(planes[2]) << 64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::Participant;

    #[test]
    fn cached_basis_matches_reference_xof() {
        for test in 0..5u8 {
            let context = Context {
                network: Network(std::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ test)),
                proposer: Participant::new(u32::from(test) * 12),
                user: [test ^ 0x42; 32].into(),
            };
            let mut frame = Frame::new(&context, &[]).unwrap();
            let mut tail = basis_tail(&context);
            for issuer in 0..super::super::VALIDATORS {
                tail[1] = issuer as u8;
                let root = std::array::from_fn(|i| (issuer as u8) ^ (i as u8) ^ test);
                let prefix = basis_prefix(&root, &context.network);
                let mut expected = [[0; 32]; 32];
                let selector = context.basis(&root, issuer, &mut expected);
                for backend in [Platform::portable(), Platform::detect()] {
                    frame.platform = backend;
                    for count in [SELECTOR_BITS + 2, 32] {
                        let mut got = [[0x71; 32]; 32];
                        let s = frame.basis(&prefix, &tail, &mut got[..count]);
                        assert_eq!(s, selector);
                        assert_eq!(&got[..count], &expected[..count]);
                    }
                }
            }
        }
    }

    #[test]
    fn batched_endings_match_full_blake3_inputs() {
        let context = Context {
            network: Network(std::array::from_fn(|i| i as u8)),
            proposer: Participant::new(17),
            user: [0x42; 32].into(),
        };
        let credential = Credential(std::array::from_fn(|i| {
            std::array::from_fn(|j| (73 * i + 17 * j + 1) as u8)
        }));
        for len in [0, 1, 18, 19, 81, 82] {
            let message = vec![0x93; len];
            let mut frame = Frame::new(&context, &message).unwrap();
            // A previously hashed branch and issuer must leave no input bytes behind.
            frame.both(12, &credential);
            let (u0, u1) = frame.both(37, &credential);
            for (j, row) in ROWS.into_iter().enumerate() {
                for (d, bits) in [u0, u1].into_iter().enumerate() {
                    let mut label = Vec::from(&b"CT-LMAC-v1\0\0"[..]);
                    label.extend([17, len as u8]);
                    label.extend([0x42; 32]);
                    label.extend_from_slice(&message);
                    label.resize(128, 0);
                    label.extend([37, j as u8, d as u8]);
                    label.resize(160, 0);
                    for (byte, &mask_byte) in credential.0[20].iter().enumerate() {
                        let mut k = if d == 1 { mask_byte } else { 0 };
                        for (i, word) in credential.0[..20].iter().enumerate() {
                            if row & (1 << i) != 0 {
                                k ^= word[byte];
                            }
                        }
                        label.push(k);
                    }
                    let expected = blake3::keyed_hash(context.network.as_bytes(), &label);
                    for t in 0..3 {
                        assert_eq!(
                            (bits >> (32 * t + j)) as u8 & 1,
                            expected.as_bytes()[0] >> t & 1
                        );
                    }
                }
            }
        }
        assert!(Frame::new(&context, &[0; 83]).is_none());
    }
}
