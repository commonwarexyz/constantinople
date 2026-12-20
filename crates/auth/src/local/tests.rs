//! End-to-end checks of the ordinary profile and its wire boundaries.

use super::*;
use crate::{PrivateKey, Rejection, Report, mixed_status};
use commonware_codec::{Decode, DecodeExt, Encode, EncodeSize};
use commonware_utils::test_rng;

const MESSAGE: [u8; 82] = [0x3a; 82];
const DIGEST: [u8; 32] = [0x2e; 32];
const PROPOSER: Participant = Participant::new(17);

#[test]
fn full_xof_group_preserves_basis_words_and_selector_offset() {
    let context = Context {
        network: Network([0x53; 32]),
        proposer: PROPOSER,
        user: PrivateKey::from([23; 32]).public_key(),
    };
    for issuer in 0..VALIDATORS {
        let root = [issuer as u8; 32];
        let mut narrow = [[0; 32]; SELECTOR_BITS];
        let mut full = [[0; 32]; XOF_GROUP];
        let expected = context.basis(&root, issuer, &mut narrow);
        let selector = context.basis(&root, issuer, &mut full);
        assert_eq!(&full[..SELECTOR_BITS], &narrow);
        assert_eq!(selector, expected);
        let bytes = full.as_flattened()[640..644].try_into().unwrap();
        assert_eq!(
            selector,
            u32::from_le_bytes(bytes) & ((1 << SELECTOR_BITS) - 1)
        );
    }
}

struct Fixture {
    nodes: Vec<Node>,
    wallet: Wallet,
    key: SharedKey,
}

impl Fixture {
    fn new() -> Self {
        let mut rng = test_rng();
        let network = Network([0x53; 32]);
        let nodes: Vec<_> = NodeKeys::generate(&mut rng)
            .into_iter()
            .enumerate()
            .map(|(i, entry)| {
                let encoded = entry.encode();
                assert_eq!(encoded.len(), 101 * 32);
                let keys = NodeKeys::decode(encoded).unwrap();
                Node::new(network, Participant::new(i as u32), keys)
            })
            .collect();
        let user = PrivateKey::random(&mut rng);
        let public = user.public_key();
        let key = user
            .with_validator(b"test", &PrivateKey::random(&mut rng).public_key())
            .unwrap();
        let credentials = nodes
            .iter()
            .map(|node| node.credential(PROPOSER, public))
            .collect();
        let wallet = Wallet::new(network, PROPOSER, public, credentials);
        Self { nodes, wallet, key }
    }

    fn proposer(&self) -> &Node {
        &self.nodes[usize::from(PROPOSER)]
    }

    fn submit(&self) -> Submission<u64> {
        self.wallet.submit(&self.key, 7, &MESSAGE, &DIGEST)
    }
}

#[test]
fn roster_identity_includes_distinct_keys_in_consensus_order() {
    let mut roster: Vec<_> = (0..VALIDATORS as u8)
        .map(|i| ([i; 32], [i + 1; 32].into()))
        .collect();
    let network = Network::new(&roster).unwrap();
    assert!(Network::new(&roster[1..]).is_none());
    roster.swap(1, 2);
    assert!(Network::new(&roster).is_none());
    roster.swap(1, 2);
    roster[1].1 = roster[49].1;
    assert!(Network::new(&roster).is_none());
    roster[1].1 = [99; 32].into();
    assert_ne!(Network::new(&roster).unwrap(), network);
}

#[test]
fn local_submission_binds_channel_and_preserves_legacy_encoding() {
    let f = Fixture::new();
    let submitted = f.submit();
    let wire = submitted.encode();
    assert_eq!(wire, f.submit().encode());
    assert_eq!(wire.len(), submitted.encode_size());
    assert_eq!(submitted.authenticator.encode_size(), 801);
    let decoded = Submission::<u64>::decode_cfg(wire.clone(), &((), VALIDATORS)).unwrap();
    assert_eq!(decoded, submitted);
    assert!(
        Submission::<u64>::decode_cfg(wire.slice(..wire.len() - 1), &((), VALIDATORS)).is_err()
    );
    assert!(Submission::<u64>::decode_cfg(wire, &((), VALIDATORS + 1)).is_err());
    let network = f.proposer().network();
    decoded
        .verify_channel(network, PROPOSER, &f.key, &DIGEST)
        .unwrap();
    assert_eq!(
        decoded.verify_channel(Network([7; 32]), PROPOSER, &f.key, &DIGEST),
        Err(Rejection::Channel)
    );
    assert_eq!(
        decoded.verify_channel(network, PROPOSER, &f.key, &[0; 32]),
        Err(Rejection::Channel)
    );
    assert_eq!(
        decoded.verify_channel(network, Participant::new(0), &f.key, &DIGEST),
        Err(Rejection::NotProposer)
    );
    assert_eq!(
        decoded.admit(PROPOSER, &f.key, &DIGEST, VALIDATORS),
        Err(Rejection::Authenticator)
    );
    let old = Submission::new(&vec![f.key.clone(); VALIDATORS], PROPOSER, 7u64, &DIGEST);
    let encoded = old.encode();
    assert_eq!(encoded[PROPOSER.encode_size() + 7u64.encode_size()], 50);
    assert_eq!(
        Submission::<u64>::decode_cfg(encoded, &((), VALIDATORS)).unwrap(),
        old
    );
    assert_eq!(
        old.verify_channel(network, PROPOSER, &f.key, &DIGEST),
        Err(Rejection::Authenticator)
    );
}

#[test]
fn all_fifty_voters_score_private_fields_under_the_designated_proposer() {
    let f = Fixture::new();
    assert_eq!(std::mem::size_of::<Credential>(), 672);
    let public = f.wallet.context.user;
    let fields = f.submit().authenticator;
    assert!(f.proposer().screen(public, &MESSAGE, &fields));
    assert!(!f.proposer().screen(public, &[7; 82], &fields));
    assert!(!f.proposer().screen([9; 32].into(), &MESSAGE, &fields));
    assert!(!f.nodes[0].screen(public, &MESSAGE, &fields));
    let columns = fields.column_fields();
    assert_eq!(columns.as_bytes().len(), 600);
    assert_eq!(columns.bits(), COLUMN_BITS);
    assert!(!f.proposer().screen(public, &MESSAGE, &columns));
    let mut reports = Vec::new();
    for (i, node) in f.nodes.iter().enumerate() {
        let x = columns.get(i).unwrap();
        assert_eq!(x.x(), fields.get(i).unwrap().x());
        let score = node.score(PROPOSER, public, &MESSAGE, &x);
        assert_eq!(score, CAP);
        // A flipped bit gives a nonzero rank-one outer product.
        let mut changed = x.x();
        changed[0] ^= 1;
        let mut bytes = [0; 16];
        bytes[..12].copy_from_slice(&changed);
        let altered = Tag::local(u128::from_le_bytes(bytes), 0);
        assert_eq!(node.score(PROPOSER, public, &MESSAGE, &altered), CAP - 1);
        reports.push(Report::scored(&[score]));
    }
    assert_eq!(
        mixed_status(&reports[9..], VALIDATORS as u32, &[true]),
        [true]
    );
}

#[test]
fn screen_tolerates_exactly_nine_bad_issuers() {
    let f = Fixture::new();
    let public = f.wallet.context.user;
    let submitted = f.submit();
    let fields = &submitted.authenticator;
    for faults in [0, 1, 9, 10, 50] {
        // Corrupt only Y. These changes cause a deterministic disagreement and
        // must never leak into a column or pass the original channel MAC.
        let mut wire = fields.as_bytes().to_vec();
        for field in wire.as_chunks_mut::<16>().0.iter_mut().take(faults) {
            field[15] ^= 1;
        }
        let changed = Tags::read_packed(
            &mut commonware_codec::Copying(&wire),
            UPLOAD_BITS,
            VALIDATORS,
        )
        .unwrap();
        assert_eq!(changed.column_fields(), fields.column_fields());
        assert_eq!(
            f.proposer().screen(public, &MESSAGE, &changed),
            faults <= FAULTS
        );
        let envelope = Submission {
            authenticator: changed,
            ..submitted.clone()
        };
        assert_eq!(
            envelope
                .verify_channel(f.proposer().network(), PROPOSER, &f.key, &DIGEST)
                .is_ok(),
            faults == 0
        );
    }
}

// Independent vectors from the reference matrix construction and Python
// BLAKE3. Hashing the byte strings covers every slot without a large fixture.
#[test]
fn projected_wire_matches_reference() {
    let roster: Vec<_> = (0..VALIDATORS as u8)
        .map(|i| ([i; 32], [i + 1; 32].into()))
        .collect();
    let network = Network::new(&roster).unwrap();
    let user = PublicKey::from(std::array::from_fn(|j| j as u8));
    let nodes: Vec<_> = (0..VALIDATORS as u8)
        .map(|i| {
            Node::new(
                network,
                Participant::new(i.into()),
                NodeKeys {
                    mask: [170 + i; 32],
                    outgoing: [[i + 1; 32]; VALIDATORS],
                    incoming: std::array::from_fn(|j| [j as u8 + 1; 32]),
                },
            )
        })
        .collect();
    let credentials: Vec<_> = nodes.iter().map(|n| n.credential(PROPOSER, user)).collect();
    assert_eq!(
        blake3::hash(&credentials[17].encode()).to_hex().as_str(),
        "23b26b0c889e927b5d9b78f1086705690e1ca2531663ac626574b903f0a52331"
    );
    let wallet = Wallet::new(network, PROPOSER, user, credentials);
    let channel = PrivateKey::from([6; 32])
        .with_validator(b"test", &PrivateKey::from([7; 32]).public_key())
        .unwrap();
    let message: [u8; 82] = std::array::from_fn(|i| i as u8);
    let tags = wallet.submit(&channel, (), &message, &DIGEST).authenticator;
    assert_eq!(
        blake3::hash(tags.as_bytes()).to_hex().as_str(),
        "935e685936058eab93d38c3ded81266943346047d029be1d1f60ca21bbe61495"
    );
    assert_eq!(
        blake3::hash(tags.column_fields().as_bytes())
            .to_hex()
            .as_str(),
        "5d3abbb8963bb5ec4bd6144c10e09ef07ff1212e32b289cd88c437df7c7b19ad"
    );
    assert!(nodes[17].screen(user, &message, &tags));
}
