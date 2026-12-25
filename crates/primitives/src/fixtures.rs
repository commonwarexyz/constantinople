//! Deterministic keys and block bodies for isolated tests.

use crate::{
    Wallet,
    epoch::{self, Identity, Roster, VoteSeed},
};
use commonware_cryptography::Hasher;
use commonware_cryptography_blake3::Blake3;
use commonware_utils::TryCollect;

/// A frame whose current and successor keys coincide, so materialization fails.
pub fn malformed_payment(value: std::num::NonZeroU64) -> crate::LazySignedTransaction<Blake3> {
    use crate::{AccountKey, LazySignedTransaction, Transaction, TransactionSignature};
    use commonware_codec::{DecodeExt, FixedSize, Write};
    use commonware_cryptography::blake3;

    let account = AccountKey::from([1; 32]);
    let mut encoded = Vec::new();
    Transaction::<blake3::Digest>::new(account, account, value).write(&mut encoded);
    encoded.extend_from_slice(&[0xff; TransactionSignature::SIZE]);
    LazySignedTransaction::decode(encoded).expect("valid payment frame")
}

/// A body of exactly `size` encoded bytes near the block limit. Only the framing is valid.
pub fn sized_block_body(size: usize) -> Vec<crate::LazySignedTransaction<Blake3>> {
    use commonware_codec::EncodeSize;
    use std::num::NonZeroU64;

    type Frame = crate::LazySignedTransaction<Blake3>;
    // Alternate amounts so changing their width always costs exactly one byte.
    let one = [1, 2].map(|n| malformed_payment(NonZeroU64::new(n).unwrap()));
    let two = [128, 129].map(|n| malformed_payment(NonZeroU64::new(n).unwrap()));

    // After eight frames the references have a fixed width.
    let sample: Vec<_> = one
        .iter()
        .cycle()
        .take(crate::SLOT_COUNT + 1)
        .cloned()
        .collect();
    let prefix = Frame::block_bytes(&sample[..crate::SLOT_COUNT]);
    let step = Frame::block_bytes(&sample) - prefix;
    let mut count = crate::SLOT_COUNT + (size - prefix) / step;
    if count.encode_size() + prefix + (count - crate::SLOT_COUNT) * step > size {
        count -= 1;
    }
    let extra = size - count.encode_size() - prefix - (count - crate::SLOT_COUNT) * step;
    let body: Vec<_> = (0..count)
        .map(|i| {
            if i < extra {
                two[i % 2].clone()
            } else {
                one[i % 2].clone()
            }
        })
        .collect();
    assert_eq!(count.encode_size() + Frame::block_bytes(&body), size);
    body
}

/// Synthetic consecutive slot commitments for settlement without a signature check.
pub fn key_use(position: u64) -> crate::KeyUse {
    fn head(step: u64) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&step.to_be_bytes());
        bytes
    }
    let step = position / crate::SLOT_COUNT as u64;
    crate::KeyUse {
        generation: 0,
        position,
        label: [0; 16],
        current: head(step),
        update: crate::auth::Update::Payment {
            next: head(step + 1),
            opening: (step == 0).then(|| std::sync::Arc::new([head(0); crate::SLOT_COUNT])),
        },
    }
}

/// A test wallet with eight signing slots.
pub fn wallet(seed: u64) -> Wallet {
    let secret = Blake3::hash(&[b"constantinople/test/wallet", &seed.to_be_bytes()]);
    Wallet::new(secret.0)
}

pub fn vote_seed(name: &Identity) -> VoteSeed {
    VoteSeed::new(Blake3::hash(&[b"constantinople/test/votes", name.as_ref()]).0)
}

/// The last registration authenticates the final handoff in the test.
pub fn rosters(names: &[Identity], epochs: u64) -> Vec<Roster> {
    (0..=epochs)
        .map(|index| {
            names
                .iter()
                .map(|name| (name.clone(), epoch::roots(&vote_seed(name), name, index)))
                .try_collect()
                .unwrap()
        })
        .collect()
}

use crate::epoch::{
    CONSENSUS_NAMESPACE, Checkpoint, LightVerifier, PrivateKey, SuperTree, VoteScheme,
};
use commonware_consensus::simplex::types::{Finalization, Finalize, Proposal};
use commonware_cryptography::{Digest, Signer};
use commonware_parallel::Sequential;

/// Four signers and their shared public registration for a single epoch.
pub struct Committee {
    pub signers: Vec<VoteScheme>,
    pub checkpoint: Checkpoint,
    tree: SuperTree,
}

impl Committee {
    pub fn new(epoch: u64) -> Self {
        // A fixture signs at most one direct proof per height. Build one
        // active subtree and keep the production root and path dimensions.
        let members: Vec<_> = (0..4)
            .map(|index| {
                let name = PrivateKey::from_seed(index).public_key();
                let (seed, label) = epoch::derive(&vote_seed(&name), &name, epoch);
                let signer = commonware_cryptography_wots_c::consensus::EpochTree::build_prefix(
                    seed,
                    label,
                    1,
                    &Sequential,
                );
                (name, signer)
            })
            .collect();
        let roster: Roster = members
            .iter()
            .map(|(name, signer)| (name.clone(), signer.roots()))
            .try_collect()
            .unwrap();
        let tree = SuperTree::build(&roster, &Sequential).unwrap();
        let checkpoint = Checkpoint {
            epoch,
            root: tree.root(),
            participants: 4,
        };
        let signers = members
            .into_iter()
            .map(|(_, signer)| {
                VoteScheme::signer(CONSENSUS_NAMESPACE, roster.clone(), signer).unwrap()
            })
            .collect();
        Self {
            signers,
            checkpoint,
            tree,
        }
    }

    /// Sign one proposal and attach the paths to the epoch super root.
    pub fn finalize<D: Digest>(&self, proposal: Proposal<D>) -> Finalization<LightVerifier, D> {
        assert_eq!(proposal.round.epoch().get(), self.checkpoint.epoch);
        let votes = self
            .signers
            .iter()
            .map(|signer| Finalize::sign(signer, proposal.clone()).unwrap())
            .collect::<Vec<_>>();
        let full = Finalization::from_finalizes(
            &self.signers[0],
            commonware_utils::non_empty![@&votes],
            &Sequential,
        )
        .unwrap();
        Finalization {
            proposal,
            certificate: self.tree.prove_certificate(full.certificate).unwrap(),
        }
    }
}
