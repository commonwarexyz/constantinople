//! One-account cost of the two MAC paths with enrollment and transport
//! outside the transaction timings. All credentials and DH keys are genuine.

use commonware_utils::{Participant, test_rng};
use constantinople_auth::{
    PrivateKey, Submission,
    local::{CAP, Network, Node, NodeKeys, Request, VALIDATORS, Wallet},
    tag_bits,
};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

fn measure(c: &mut Criterion) {
    let mut rng = test_rng();
    let user = PrivateKey::random(&mut rng);
    let public = user.public_key();
    let proposer = Participant::new(0);
    let voter = Participant::new(1);
    let channels: Vec<_> = (0..VALIDATORS)
        .map(|_| PrivateKey::random(&mut rng))
        .collect();
    let roster: Vec<_> = channels
        .iter()
        .enumerate()
        .map(|(i, key)| ([i as u8; 32], key.public_key()))
        .collect();
    let network = Network::new(&roster).unwrap();
    let nodes: Vec<_> = NodeKeys::generate(&mut rng)
        .into_iter()
        .enumerate()
        .map(|(i, keys)| Node::new(network, Participant::new(i as u32), keys))
        .collect();
    let keys: Vec<_> = channels
        .iter()
        .map(|k| user.with_validator(b"bench", &k.public_key()).unwrap())
        .collect();
    let credentials = nodes
        .iter()
        .zip(&keys)
        .map(|(node, key)| {
            let req = Request::new(network, node.me(), proposer, public, key);
            let reply = node.issue(&req, key).unwrap();
            req.open(network, node.me(), key, &reply).unwrap()
        })
        .collect();
    let wallet = Wallet::new(network, proposer, public, credentials);
    let request = Request::new(network, voter, proposer, public, &keys[1]);
    c.bench_function("local/issue", |b| {
        b.iter(|| nodes[1].issue(black_box(&request), &keys[1]).unwrap())
    });

    // Same 82-byte message and precomputed digest provided by the transaction layer.
    let msg = [7; 82];
    let digest = [8; 32];
    let local = wallet.submit(&keys[0], (), &msg, &digest);
    let legacy = Submission::new(&keys, proposer, (), &digest);
    let x = local.authenticator.column_fields().get(1).unwrap();
    assert!(nodes[0].screen(public, &msg, &local.authenticator));
    assert_eq!(nodes[1].score(proposer, public, &msg, &x), CAP);
    c.bench_function("local/wallet", |b| {
        b.iter(|| wallet.submit(&keys[0], (), black_box(&msg), &digest))
    });
    c.bench_function("local/proposer", |b| {
        b.iter(|| {
            local
                .verify_channel(network, proposer, &keys[0], &digest)
                .unwrap();
            assert!(nodes[0].screen(public, black_box(&msg), &local.authenticator));
            local.authenticator.column_fields()
        })
    });
    c.bench_function("local/voter", |b| {
        b.iter(|| nodes[1].score(proposer, public, black_box(&msg), &x))
    });
    c.bench_function("local/voter_mismatch", |b| {
        b.iter(|| nodes[1].score(proposer, public, black_box(&[9; 82]), &x))
    });
    c.bench_function("legacy/wallet", |b| {
        b.iter(|| Submission::new(black_box(&keys), proposer, (), &digest))
    });
    c.bench_function("legacy/proposer", |b| {
        b.iter(|| {
            legacy
                .admit(proposer, &keys[0], black_box(&digest), VALIDATORS)
                .unwrap()
        })
    });
    let bits = tag_bits(VALIDATORS as u32);
    let expected = legacy.authenticator.get(1).unwrap();
    c.bench_function("legacy/voter", |b| {
        b.iter(|| keys[1].tag.tag(proposer, black_box(&digest), bits) == expected)
    });
}

criterion_group!(benches, measure);
criterion_main!(benches);
