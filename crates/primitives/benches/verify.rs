//! Measure the cost of opening a lazy block body and verifying WOTS+C
//! signatures. Key generation and transaction framing run outside the timer.

use bytes::Bytes;
use commonware_codec::{Decode, Encode, RangeCfg};
use commonware_cryptography::Hasher;
use commonware_cryptography_blake3::Blake3;
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_utils::NZUsize;
use constantinople_primitives::{
    LazySignedTransaction, Transaction, Wallet, preload_transaction_slice, verify_transaction_batch,
};
use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::num::NonZeroU64;

const NAMESPACE: &[u8] = b"verify-bench";

fn encoded_body(count: usize, senders: usize) -> Bytes {
    // Each sender advances its slots in round-robin order.
    let height = count.div_ceil(senders).next_power_of_two().ilog2() as u8;
    let wallets: Vec<_> = (0..senders)
        .map(|i| {
            let seed = Blake3::hash(&[
                &count.to_be_bytes(),
                &senders.to_be_bytes(),
                &i.to_be_bytes(),
            ]);
            Wallet::new(seed.0, height.min(3)).unwrap()
        })
        .collect();

    // Sign in round-robin order so senders can have multiple payments in a block.
    (0..count)
        .map(|i| {
            let sender = &wallets[i % senders];
            let recipient = wallets[(i + 1) % senders].public_key();
            let tx = Transaction::new(
                sender.public_key(),
                recipient,
                NonZeroU64::MIN,
                (i / senders) as u64,
            );
            LazySignedTransaction::new(
                tx.seal_and_sign(sender, NAMESPACE, &mut Blake3::default())
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>()
        .encode()
}

fn bench(c: &mut Criterion) {
    let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();
    let mut group = c.benchmark_group("verify");
    group.sample_size(10);
    for (count, senders) in [
        (1_000, 1_000),
        (10_000, 10_000),
        (50_000, 50_000),
        (10_000, 16),
    ] {
        let encoded = encoded_body(count, senders);
        let cfg = (RangeCfg::new(count..=count), ());
        group.throughput(Throughput::Elements(count as u64));
        group.bench_function(BenchmarkId::new(format!("{senders}_senders"), count), |b| {
            b.iter_batched(
                || Vec::<LazySignedTransaction<Blake3>>::decode_cfg(encoded.clone(), &cfg).unwrap(),
                |body| {
                    assert!(preload_transaction_slice(&body, &strategy));
                    assert!(verify_transaction_batch(NAMESPACE, &body, &strategy));
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
