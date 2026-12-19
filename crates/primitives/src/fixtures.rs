//! Deterministic keys and block bodies for isolated tests.

use crate::{
    Wallet,
    epoch::{self, Identity, Roster, VoteSeed},
};
use commonware_cryptography::Hasher;
use commonware_cryptography_blake3::Blake3;
use commonware_utils::TryCollect;

/// A body of exactly `size` encoded bytes near the block limit. Only the framing is valid.
pub fn sized_block_body(size: usize) -> Vec<crate::LazySignedTransaction<Blake3>> {
    use crate::{LazySignedTransaction, Transaction, TransactionSignature};
    use commonware_codec::{DecodeExt as _, EncodeSize as _, FixedSize as _, Write as _};
    use commonware_cryptography::blake3;

    // Clone a minimum frame to share its deferred payload across most of the body.
    let filler = |len: usize| {
        let mut encoded = Vec::new();
        len.write(&mut encoded);
        encoded.resize(encoded.len() + len, 0xff);
        LazySignedTransaction::decode(encoded).expect("valid lazy transaction frame")
    };
    let minimum = Transaction::<blake3::Digest>::SIZE + TransactionSignature::MIN_SIZE;
    let transaction = filler(minimum);
    let frame = transaction.encode_size();
    let count = (size - (size / frame).encode_size()) / frame;
    let mut body = vec![transaction; count];

    // Distribute the remainder without exceeding any one signature's path bound.
    let mut tail = size - count.encode_size() - count * frame;
    for item in &mut body {
        if tail == 0 {
            break;
        }
        let extra = tail.min(TransactionSignature::MAX_SIZE - TransactionSignature::MIN_SIZE);
        *item = filler(minimum + extra);
        tail -= extra;
    }
    assert_eq!(body.encode_size(), size);
    body
}

/// Synthetic consecutive slot commitments for settlement without a signature check.
pub const fn key_use(position: u64) -> crate::KeyUse {
    // Keep one label as the slot advances to distinct public keys.
    const fn head(step: u64) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[31] = (step % 255 + 1) as u8;
        bytes
    }
    let step = position / crate::SLOT_COUNT as u64;
    crate::KeyUse {
        generation: 0,
        position,
        current: head(step),
        next: head(step + 1),
    }
}

/// A small test tree with eight signing slots.
pub fn wallet(seed: u64) -> Wallet {
    let secret = Blake3::hash(&[b"constantinople/test/wallet", &seed.to_be_bytes()]);
    Wallet::new(secret.0, 3).unwrap()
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
