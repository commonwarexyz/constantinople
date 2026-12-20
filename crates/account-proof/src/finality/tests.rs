use super::*;
use commonware_codec::Encode;
use commonware_consensus::{
    simplex::types::{Context, Finalize, Proposal},
    types::{Epoch, View},
};
use commonware_cryptography::{Signer as _, certificate::Provider as _};
use commonware_utils::non_empty_range;
use constantinople_primitives::{
    epoch::{CONSENSUS_NAMESPACE, MAX_PARTICIPANTS, PrivateKey, Roster, Schedule},
    fixtures,
};
use std::sync::OnceLock;

/// Primaries signing with their own production-size trees over shared public rosters.
struct Committee {
    names: Vec<Identity>,
    signers: Vec<Schedule>,
}

impl Committee {
    fn new(namespace: &[u8], names: &[Identity], rosters: Vec<Roster>) -> Self {
        let schedule = Schedule::new(namespace, rosters).unwrap();
        let signers = names
            .iter()
            .map(|name| {
                schedule
                    .clone()
                    .with_signer(name, &fixtures::vote_seed(name))
                    .unwrap()
            })
            .collect();
        Self {
            names: names.to_vec(),
            signers,
        }
    }

    /// Both domains register the same rosters, so they share every checkpoint. Full trees are
    /// slow to build without optimizations, so the committee has a single member.
    fn pair() -> &'static (Self, Self) {
        static PAIR: OnceLock<(Committee, Committee)> = OnceLock::new();
        PAIR.get_or_init(|| {
            let names = vec![PrivateKey::from_seed(0).public_key()];
            let rosters = fixtures::rosters(&names, 1);
            (
                Self::new(CONSENSUS_NAMESPACE, &names, rosters.clone()),
                Self::new(CODED_MAC_NAMESPACE, &names, rosters),
            )
        })
    }

    fn checkpoint(&self, epoch: u64) -> Checkpoint {
        self.signers[0].checkpoints()[epoch as usize]
    }

    fn header(&self, height: u64, next_epoch: Option<Checkpoint>) -> ExecutionHeader {
        let epoch = height / EPOCH_LENGTH;
        let view = height % EPOCH_LENGTH + 1;
        let parent = Blake3::hash(&[height.to_be_bytes().as_slice()]);
        ExecutionHeader {
            context: Context {
                round: Round::new(Epoch::new(epoch), View::new(view)),
                leader: self.names[0].clone(),
                parent: (View::new(view - 1), commitment(parent)),
            },
            parent,
            height,
            timestamp: height,
            state_root: parent,
            state_range: non_empty_range!(0, 1),
            transactions_root: parent,
            next_epoch,
            transactions_range: non_empty_range!(0, 1),
        }
    }

    /// A quorum finalization, its commitment and the header it commits to.
    fn certificate(&self, header: &ExecutionHeader) -> Vec<u8> {
        let encoded = header.encode();
        let commitment = commitment(Blake3::hash(&[encoded.as_ref()]));
        let round = header.context.round;
        let proposal = Proposal::new(round, header.context.parent.0, commitment);
        let schemes: Vec<_> = self
            .signers
            .iter()
            .map(|schedule| schedule.scoped(round.epoch()).unwrap().into_full().unwrap())
            .collect();
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme.as_ref(), proposal.clone()).unwrap())
            .collect();
        let full = Finalization::from_finalizes(
            schemes[0].as_ref(),
            commonware_utils::non_empty![@&votes],
            &Sequential,
        )
        .unwrap();
        let tree = self.signers[0].super_tree(round.epoch()).unwrap();
        let proof = Certificate {
            proposal,
            certificate: tree.prove_certificate(full.certificate).unwrap(),
        };
        [proof.encode(), commitment.encode(), encoded].concat()
    }

    /// The signed boundary of epoch zero and a target in epoch one.
    fn handoff(&self) -> [Vec<u8>; 2] {
        let boundary = self.header(EPOCH_LENGTH - 1, Some(self.checkpoint(1)));
        let target = self.header(EPOCH_LENGTH, None);
        [self.certificate(&boundary), self.certificate(&target)]
    }
}

fn commitment(block: Digest) -> Commitment {
    // One minimum and three extra shards; the light client never decodes them.
    let bytes = [block.as_ref(), &[0; 64][..], &[0, 1, 0, 3][..]].concat();
    Commitment::decode(Copying(&bytes)).unwrap()
}

#[test]
fn coded_mac_domain_is_pinned_across_handoff_and_rejects_the_other_domain() {
    let (default, coded) = Committee::pair();
    let genesis = coded.checkpoint(0);
    assert_eq!(genesis, default.checkpoint(0));
    let [default_boundary, default_target] = default.handoff();
    let [coded_boundary, coded_target] = coded.handoff();

    // The pinned domain carries the learned checkpoint into the next epoch.
    let boundary = verify_finalization_in(Domain::CodedMacs, genesis, &coded_boundary).unwrap();
    assert_eq!(boundary.header.height, EPOCH_LENGTH - 1);
    let next = boundary.header.next_epoch.unwrap();
    assert_eq!(next, coded.checkpoint(1));
    let target = verify_finalization_in(Domain::CodedMacs, next, &coded_target).unwrap();
    assert_eq!(target.header.height, EPOCH_LENGTH);
    assert_eq!(target.round.epoch().get(), 1);

    // The default entry point still accepts the default domain on the same anchors.
    let boundary = verify_finalization(genesis, &default_boundary).unwrap();
    assert_eq!(boundary.header.next_epoch, Some(next));
    assert!(verify_finalization(next, &default_target).is_some());
    assert!(verify_finalization_in(Domain::Consensus, next, &default_target).is_some());

    // Each domain rejects the other's real quorum before and after the handoff.
    for (trust, coded_bytes, default_bytes) in [
        (genesis, &coded_boundary, &default_boundary),
        (next, &coded_target, &default_target),
    ] {
        assert!(verify_finalization(trust, coded_bytes).is_none());
        assert!(verify_finalization_in(Domain::Consensus, trust, coded_bytes).is_none());
        assert!(verify_finalization_in(Domain::CodedMacs, trust, default_bytes).is_none());
    }

    // A checkpoint only verifies its own epoch.
    assert!(verify_finalization_in(Domain::CodedMacs, genesis, &coded_target).is_none());
    assert!(verify_finalization_in(Domain::CodedMacs, next, &coded_boundary).is_none());
}

#[test]
fn coded_mac_finalizations_are_bounded_and_check_their_boundaries() {
    let (_, coded) = Committee::pair();
    let genesis = coded.checkpoint(0);
    let verify = |trust, bytes: &[u8]| verify_finalization_in(Domain::CodedMacs, trust, bytes);
    let [boundary, _] = coded.handoff();
    assert!(verify(genesis, &boundary).is_some());

    // Every truncation, trailing byte and oversized input fails to decode or authenticate.
    for end in 0..boundary.len() {
        assert!(verify(genesis, &boundary[..end]).is_none());
    }
    assert!(verify(genesis, &[boundary.as_slice(), &[0]].concat()).is_none());
    let mut oversized = boundary.clone();
    oversized.resize(1024 * 1024 + 1, 0);
    assert!(verify(genesis, &oversized).is_none());

    // The trusted committee size bounds the verifier and must match the anchor.
    for participants in [0, 2, MAX_PARTICIPANTS + 1] {
        let trust = Checkpoint {
            participants,
            ..genesis
        };
        assert!(verify(trust, &boundary).is_none());
    }

    // Signed headers still need a well-formed successor exactly at the boundary.
    let last = EPOCH_LENGTH - 1;
    let wrong = |change: fn(&mut Checkpoint)| {
        let mut next = coded.checkpoint(1);
        change(&mut next);
        Some(next)
    };
    for header in [
        coded.header(last, None),
        coded.header(last, wrong(|next| next.participants = 2)),
        coded.header(last, wrong(|next| next.epoch = 2)),
        coded.header(last - 1, Some(coded.checkpoint(1))),
    ] {
        assert!(verify(genesis, &coded.certificate(&header)).is_none());
    }
    let interior = coded.header(last - 1, None);
    assert!(verify(genesis, &coded.certificate(&interior)).is_some());
}

/// Regenerate the browser's two coded handoffs from fresh native signatures.
#[test]
#[ignore = "fixture export via just coded-mac-fixture"]
fn export_coded_mac_feed() {
    use std::fmt::Write as _;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(out, "{byte:02x}").unwrap();
        }
        out
    }

    let path = std::env::var_os("EXPLORER_CODED_MAC_FEED_PATH").unwrap();
    let names: Vec<_> = (0..4)
        .map(|seed| PrivateKey::from_seed(seed).public_key())
        .collect();
    let coded = Committee::new(CODED_MAC_NAMESPACE, &names, fixtures::rosters(&names, 2));
    let genesis = coded.checkpoint(0);
    let mut trust = genesis;
    let mut transitions = Vec::new();
    for epoch in 1..=2 {
        let height = epoch * EPOCH_LENGTH;
        for header in [
            coded.header(height - 1, Some(coded.checkpoint(epoch))),
            coded.header(height, None),
        ] {
            let bytes = coded.certificate(&header);
            assert!(verify_finalization(trust, &bytes).is_none());
            let verified = verify_finalization_in(Domain::CodedMacs, trust, &bytes).unwrap();
            if let Some(next) = verified.header.next_epoch {
                trust = next;
            }
            transitions.push(format!("\"{}\"", hex(&bytes)));
        }
        assert_eq!(trust, coded.checkpoint(epoch));
    }
    let json = format!(
        "{{\n    \"namespace\": \"{}\",\n    \"verificationMaterial\": \"{}\",\n    \"transitions\": [\n        {}\n    ]\n}}\n",
        std::str::from_utf8(CODED_MAC_NAMESPACE).unwrap(),
        hex(&genesis.encode()),
        transitions.join(",\n        "),
    );
    std::fs::write(path, json).unwrap();
}
