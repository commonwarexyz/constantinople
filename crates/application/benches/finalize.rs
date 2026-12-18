//! Compares sequential, joined, and separately spawned scheduling of the two
//! merkleizes in `finalize_execution`. Production joins both futures on the
//! calling task so their lifetimes are tied to the caller; dropping a spawned
//! task's handle does not stop the task. All three schedules must produce
//! identical roots.

// The layout of the main future nests deeper than the compiler's default limit.
#![recursion_limit = "256"]

use commonware_allocator::mimalloc::{Config, MiMalloc, Purge, Reserve};
use commonware_cryptography::{Blake3, Hasher as _};
use commonware_glue::stateful::db::{DatabaseSet, Merkleized as _, Unmerkleized as _};
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    BLOB_PAGE_SIZE, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    tokio,
};
use commonware_storage::{
    journal::{
        authenticated::{Config as MerkleConfig, ResidentHeight},
        contiguous::{
            fixed::Config as FixedJournalConfig, variable::Config as VariableJournalConfig,
        },
    },
    qmdb::{current::unordered::fixed::Config as FixedConfig, keyless::fixed as keyless_fixed},
    translator::EightCap,
};
use commonware_utils::{NZU64, NZUsize};
use constantinople_application::{
    consensus::{self, Databases},
    executor::PreparedTransfer,
};
use constantinople_primitives::{Account, AccountKey, Nonce};
use core::num::NonZeroUsize;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[global_allocator]
static ALLOC: MiMalloc = MiMalloc::new(Config {
    purge: Purge::After(Duration::from_secs(10)),
    reserve: Some(Reserve::pinned(2 << 30)),
    ..Config::DEFAULT
});

type Dbs = Databases<tokio::Context, Blake3, EightCap, Rayon>;

const ACCOUNTS: u64 = 1_000_000;

/// Page-cache size shared by both databases, in bytes.
const CACHE_BYTES: usize = 512 * 1024 * 1024;

const TXS: usize = 32_768;
const WARMUP: usize = 3;
const ITERS: usize = 10;

fn key(index: u64) -> AccountKey {
    AccountKey::try_from(Blake3::hash(&[&index.to_le_bytes()]).as_ref()).expect("32-byte key")
}

fn state_config(strategy: Rayon, cache: &CacheRef) -> FixedConfig<EightCap, Rayon> {
    FixedConfig {
        merkle: MerkleConfig {
            partition: "finalize-state-metadata".into(),
            resident_height: ResidentHeight::default(),
            replay_buffer: NZUsize!(1 << 20),
            strategy,
        },
        log: FixedJournalConfig {
            partition: "finalize-state-log".into(),
            items_per_blob: NZU64!(1 << 20),
            page_cache: cache.clone(),
            write_buffer: NZUsize!(1 << 20),
            replay_buffer: NZUsize!(1 << 20),
        },
        grafted_metadata_partition: "finalize-state-grafted-metadata".into(),
        translator: EightCap,
        init_cache: Some(NZUsize!(1 << 18)),
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(1),
    }
}

fn transaction_config(strategy: Rayon, cache: &CacheRef) -> keyless_fixed::CompactConfig<Rayon> {
    keyless_fixed::CompactConfig {
        strategy,
        witness: VariableJournalConfig {
            partition: "finalize-transactions-witness".into(),
            items_per_section: NZU64!(1 << 16),
            compression: None,
            codec_config: (),
            page_cache: cache.clone(),
            write_buffer: NZUsize!(1 << 20),
            replay_buffer: NZUsize!(1 << 20),
        },
    }
}

fn transfers() -> Vec<PreparedTransfer> {
    (0..TXS)
        .map(|i| PreparedTransfer {
            key: constantinople_primitives::fixtures::key_use(0),
            sender: key(i as u64),
            recipient: key(TXS as u64 + i as u64),
            value: 1,
            nonce: 0,
        })
        .collect()
}

fn main() {
    tokio::Runner::new(tokio::Config::default().with_worker_threads(NZUsize!(8))).start(
        |context| async move {
            let strategy = Rayon::new(ThreadPoolBuilder::new(
                NonZeroUsize::new(8).expect("threads"),
            ))
            .expect("rayon pool");
            let cache = CacheRef::new(
                paged::page_size(BLOB_PAGE_SIZE),
                NZUsize!(CACHE_BYTES / BLOB_PAGE_SIZE as usize),
            );
            let dbs = Dbs::init(
                context.child("dbs"),
                (
                    state_config(strategy.clone(), &cache),
                    transaction_config(strategy.clone(), &cache),
                ),
                None,
            )
            .await;

            // Seed 1M accounts and finalize both databases once.
            let (mut state_batch, transaction_batch) = Dbs::new_batches(&dbs.readers())
                .await
                .expect("open databases");
            for index in 0..ACCOUNTS {
                state_batch = state_batch.write(
                    key(index),
                    Some(Account {
                        signing: Default::default(),
                        balance: 1_000_000,
                        nonce: Nonce::default(),
                        tx_count: 0,
                    }),
                );
            }
            let state = state_batch.merkleize().await.expect("seed state");
            let transactions = transaction_batch.merkleize().await.expect("seed txs");
            let dbs = dbs.apply((state, transactions)).await;
            let (dbs, _, barrier) = dbs.finalize().await;
            assert!(barrier.durable().await);

            let transfers = Arc::new(transfers());
            let digests: Vec<_> = (0..TXS as u64)
                .map(|i| Blake3::hash(&[&(u64::MAX - i).to_le_bytes()]))
                .collect();

            let mut totals = [Duration::ZERO; 3];
            let mut roots: [Option<(String, String)>; 3] = [None, None, None];
            for iter in 0..(WARMUP + ITERS) {
                for variant in 0..3 {
                    let (state_batch, mut transaction_batch) = Dbs::new_batches(&dbs.readers())
                        .await
                        .expect("open databases");
                    let (staged, slots) =
                        consensus::compute(state_batch, Arc::clone(&transfers), &strategy)
                            .await
                            .expect("execution must complete");
                    let slots = slots.expect("compute");
                    for digest in &digests {
                        transaction_batch = transaction_batch.append(
                            constantinople_primitives::TransactionHistoryEntry {
                                digest: *digest,
                                sender_index: 0,
                                recipient_index: 0,
                            },
                        );
                    }

                    let start = Instant::now();
                    let (state, transactions) = match variant {
                        // Strictly sequential.
                        0 => {
                            let state = staged.merkleize(slots, Vec::new()).await.expect("state");
                            let transactions = transaction_batch.merkleize().await.expect("txs");
                            (state, transactions)
                        }
                        // futures::join! on one task (production's finalize_execution).
                        1 => {
                            let (state, transactions) = futures::join!(
                                staged.merkleize(slots, Vec::new()),
                                transaction_batch.merkleize()
                            );
                            (state.expect("state"), transactions.expect("txs"))
                        }
                        // Spawned concurrent (the rejected alternative; see module docs).
                        _ => {
                            let handle = context
                                .child("tx_merkleize")
                                .shared(true)
                                .spawn(move |_| async move { transaction_batch.merkleize().await });
                            let state = staged.merkleize(slots, Vec::new()).await.expect("state");
                            let transactions = handle.await.expect("task").expect("txs");
                            (state, transactions)
                        }
                    };
                    let elapsed = start.elapsed();

                    let pair = (
                        format!("{}", state.root()),
                        format!("{}", transactions.root()),
                    );
                    match &roots[variant] {
                        None => roots[variant] = Some(pair),
                        Some(existing) => {
                            assert_eq!(existing, &pair, "variant {variant} roots drifted")
                        }
                    }
                    if iter >= WARMUP {
                        totals[variant] += elapsed;
                    }
                }
            }

            assert_eq!(roots[0], roots[1], "sequential vs join roots");
            assert_eq!(roots[1], roots[2], "join vs spawned roots");
            for (name, total) in ["sequential", "join!", "spawned"].iter().zip(totals) {
                println!(
                    "{name:>10}: {:?} avg over {ITERS} iters",
                    total / ITERS as u32
                );
            }
            println!("roots: {:?}", roots[0].as_ref().expect("roots recorded"));
        },
    );
}
