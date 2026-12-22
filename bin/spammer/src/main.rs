//! Constantinople spam bot binary.
//!
//! Generates accounts and submits ring-transfer transactions to the relayer in
//! a continuous loop.
//!
//! Each target gets its own independent account set. A local signer keeps one
//! batch ready while the submitter has one batch in flight, hiding signing
//! latency without queueing multiple batches at a proposer.

mod accounts;
mod cli;
mod config;
mod signer;
mod submitter;

use accounts::{generate_accounts, resolve_seed_offset};
use clap::Parser;
use cli::Cli;
use commonware_allocator::mimalloc::{Config, MiMalloc, Purge, Reserve};
use commonware_runtime::{Runner as _, Strategizer as _, Supervisor as _, tokio::telemetry};
use commonware_utils::NZUsize;
use constantinople_primitives::DEFAULT_ACCOUNT_BALANCE;
use core::num::NonZeroU64;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use signer::{Tx, sign_batch};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use submitter::{RelayerSubmitter, Stats};
use tokio::sync::mpsc;
use tracing::info;

/// Pins a 2 GiB arena that is never purged. Other arenas keep freed memory for ten seconds.
#[global_allocator]
static ALLOC: MiMalloc = MiMalloc::new(Config {
    purge: Purge::After(Duration::from_secs(10)),
    reserve: Some(Reserve::pinned(2 << 30)),
    ..Config::DEFAULT
});

fn main() {
    let cli = Cli::parse();

    // Load config file if provided (deployer mode); CLI defaults are used otherwise.
    let (
        accounts_count,
        batch_size,
        value,
        seed_offset,
        relayer_url,
        relayer_submitters,
        presigned_batches,
        primary_validators,
        rayon_threads,
        accounts_jitter,
    ) = if let Some(config_path) = &cli.config {
        let cfg = config::load_config(config_path);
        let relayer_submitters = if cfg.relayer_submitters == 0 {
            cfg.primary_validators.len().max(1)
        } else {
            cfg.relayer_submitters
        };
        (
            cfg.accounts,
            cfg.batch_size,
            cfg.value,
            cfg.seed_offset,
            config::resolve_named_http_url(&cfg.relayer_url, cli.hosts.as_deref()),
            relayer_submitters,
            cfg.presigned_batches,
            if cfg.primary_validators.is_empty() {
                cli.relayer_targets.clone()
            } else {
                cfg.primary_validators
            },
            cfg.rayon_threads,
            cfg.accounts_jitter,
        )
    } else {
        (
            cli.accounts,
            cli.batch_size,
            cli.value,
            cli.seed_offset,
            cli.relayer_url
                .clone()
                .expect("provide --relayer-url or --config"),
            cli.relayer_submitters.max(1),
            cli.presigned_batches,
            cli.relayer_targets.clone(),
            cli.rayon_threads,
            cli.accounts_jitter,
        )
    };
    assert!(
        (0.0..=1.0).contains(&accounts_jitter),
        "--accounts-jitter must be between 0 and 1"
    );
    assert!(presigned_batches > 0, "--presigned-batches must be > 0");

    // Validate parameters.
    assert!(accounts_count >= 2, "need at least 2 accounts for a ring");
    assert!(value > 0, "transfer value must be > 0");
    assert!(
        value <= DEFAULT_ACCOUNT_BALANCE,
        "transfer value ({value}) must be <= DEFAULT_ACCOUNT_BALANCE ({DEFAULT_ACCOUNT_BALANCE})"
    );
    let value = NonZeroU64::new(value).expect("checked above");
    let seed_offset = resolve_seed_offset(
        seed_offset,
        accounts_count,
        relayer_submitters,
        &mut UnwrapErr(SysRng),
    );

    let runtime_cfg = commonware_runtime::tokio::Config::default();
    let runner = commonware_runtime::tokio::Runner::new(runtime_cfg);

    runner.start(|context| async move {
        // In deployer mode (--hosts), use JSON logs so Loki/Promtail can scrape them.
        let json_logs = cli.hosts.is_some();

        // Deployer mode runs on a dedicated instance scraped at the
        // deployer's fixed port; ad-hoc runs serve metrics only when a port
        // is given, since the default collides with a co-located validator.
        let metrics_address = cli
            .metrics_port
            .or_else(|| {
                cli.hosts
                    .is_some()
                    .then_some(commonware_deployer::aws::METRICS_PORT)
            })
            .map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
        telemetry::init(
            context.child("telemetry"),
            telemetry::Logs {
                level: tracing::Level::INFO,
                json: json_logs,
            },
            metrics_address,
            None,
        );

        let strategy = context.strategy(NZUsize!(rayon_threads));

        let config = RelayerModeConfig {
            relayer_url,
            accounts_count,
            batch_size: batch_size.map_or(accounts_count, |size| size.get()),
            value,
            seed_offset,
            accounts_jitter,
            relayer_submitters,
            presigned_batches,
            relayer_targets: primary_validators,
        };
        let stats = Arc::new(Stats::new(context.child("spammer")));
        run_relayer_mode(config, strategy, stats).await;
    });
}

struct RelayerModeConfig {
    relayer_url: String,
    accounts_count: u32,
    batch_size: u32,
    value: NonZeroU64,
    seed_offset: u64,
    accounts_jitter: f64,
    relayer_submitters: usize,
    presigned_batches: usize,
    relayer_targets: Vec<String>,
}

async fn run_relayer_mode(
    config: RelayerModeConfig,
    strategy: impl commonware_parallel::Strategy + 'static,
    stats: Arc<Stats>,
) {
    let RelayerModeConfig {
        relayer_url,
        accounts_count,
        batch_size,
        value,
        seed_offset,
        accounts_jitter,
        relayer_submitters,
        presigned_batches,
        relayer_targets,
    } = config;

    assert!(
        !relayer_targets.is_empty(),
        "finalization-paced spammer mode requires at least one relayer target"
    );

    info!(
        submitters = relayer_submitters,
        accounts = accounts_count,
        batch_size,
        value = value.get(),
        seed_offset,
        accounts_jitter,
        %relayer_url,
        presigned_batches,
        "starting spammer relayer mode"
    );

    let start = Instant::now();

    for index in 0..relayer_submitters {
        let account_index =
            u64::try_from(index).expect("submitter count checked during seed selection");
        let account_offset = seed_offset + account_index * u64::from(accounts_count);
        let target = relayer_target_for(&relayer_targets, index);
        let submitter = RelayerSubmitter::new(relayer_url.clone(), stats.clone(), target);
        let strategy = strategy.clone();
        tokio::spawn(submit_presigned_batches(submitter, move || {
            spawn_presigner(
                strategy.clone(),
                accounts_count as usize,
                batch_size as usize,
                value,
                accounts_jitter,
                account_offset,
                presigned_batches,
            )
        }));
    }

    let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        interval.tick().await;
        let totals = stats.totals();
        let elapsed = start.elapsed().as_secs_f64();
        let finalization_tps = if elapsed > 0.0 {
            totals.finalized as f64 / elapsed
        } else {
            0.0
        };
        info!(
            finalized = totals.finalized,
            filtered = totals.filtered,
            dropped = totals.dropped,
            unresolved = totals.unresolved,
            errors = totals.errors,
            unavailable = totals.unavailable,
            finalization_tps = format!("{finalization_tps:.0}"),
            elapsed_s = format!("{elapsed:.1}"),
            "progress"
        );
    }
}

fn spawn_presigner<St>(
    strategy: St,
    accounts_count: usize,
    base_batch_size: usize,
    value: NonZeroU64,
    accounts_jitter: f64,
    account_offset: u64,
    presigned_batches: usize,
) -> mpsc::Receiver<Vec<Tx>>
where
    St: commonware_parallel::Strategy + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(presigned_batches);

    // Wallet creation, signing and channel backpressure run off the async workers.
    tokio::task::spawn_blocking(move || {
        let mut accounts = generate_accounts(accounts_count, &strategy);
        let mut rng = JitterRng::new(account_offset.wrapping_add(1));
        let mut cursor = 0;

        loop {
            let batch_size = jittered_batch_size(base_batch_size, accounts_jitter, &mut rng);

            // Any worker can start the batch. Take the wallets and cursor
            // back together before signing the next batch on this ring.
            let (ring, next, batch) = strategy.block_on(strategy.spawn(batch_size, move |s| {
                let batch = sign_batch(&s, &accounts, value, &mut cursor, batch_size);
                (accounts, cursor, batch)
            }));
            accounts = ring;
            cursor = next;

            if sender.blocking_send(batch).is_err() {
                return;
            }
        }
    });
    receiver
}

async fn submit_presigned_batches(
    submitter: RelayerSubmitter,
    presign: impl Fn() -> mpsc::Receiver<Vec<Tx>>,
) {
    let mut batches = presign();
    while let Some(batch) = batches.recv().await {
        // Only a fully finalized batch advances every signing slot as expected.
        // Dropping the receiver discards dependent payments and stops the old signer.
        if !submitter.submit(batch).await {
            batches = presign();
        }
    }
}

fn jittered_batch_size(base: usize, accounts_jitter: f64, rng: &mut JitterRng) -> usize {
    let extra = max_extra_accounts(base, accounts_jitter);
    if extra == 0 {
        return base;
    }
    base.saturating_add(rng.range(0, extra))
}

fn max_extra_accounts(accounts: usize, accounts_jitter: f64) -> usize {
    (accounts as f64 * accounts_jitter).floor() as usize
}

fn relayer_target_for(targets: &[String], index: usize) -> Option<String> {
    if targets.is_empty() {
        return None;
    }

    targets.get(index % targets.len()).cloned()
}

/// Keeps per-batch jitter reproducible from the selected account seed.
struct JitterRng {
    state: u64,
}

impl JitterRng {
    /// `seed` of zero would lock the generator; we map it to a non-zero value.
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// Uniform integer in `lo..=hi` (inclusive). Caller must pass `lo <= hi`.
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        debug_assert!(lo <= hi);
        let span = (hi - lo) as u64 + 1;
        lo + (self.next_u64() % span) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::{
        JitterRng, jittered_batch_size, max_extra_accounts, relayer_target_for, spawn_presigner,
    };
    use commonware_parallel::Sequential;
    use constantinople_primitives::{SLOT_COUNT, TRANSACTION_NAMESPACE};
    use core::num::NonZeroU64;
    use std::time::Duration;

    /// `range` must hit both endpoints over enough draws and never escape them.
    #[test]
    fn jitter_rng_range_is_inclusive_and_bounded() {
        let mut rng = JitterRng::new(42);
        let mut hit_lo = false;
        let mut hit_hi = false;
        for _ in 0..2_000 {
            let v = rng.range(1, 5);
            assert!((1..=5).contains(&v));
            if v == 1 {
                hit_lo = true;
            }
            if v == 5 {
                hit_hi = true;
            }
        }
        assert!(hit_lo, "should sample the lower bound");
        assert!(hit_hi, "should sample the upper bound");
    }

    /// `range(lo, lo)` collapses to the constant `lo`.
    #[test]
    fn jitter_rng_range_collapses_when_lo_equals_hi() {
        let mut rng = JitterRng::new(7);
        for _ in 0..32 {
            assert_eq!(rng.range(3, 3), 3);
        }
    }

    #[test]
    fn max_extra_accounts_uses_fractional_jitter() {
        assert_eq!(max_extra_accounts(100, 0.0), 0);
        assert_eq!(max_extra_accounts(100, 0.25), 25);
        assert_eq!(max_extra_accounts(3, 0.5), 1);
        assert_eq!(max_extra_accounts(10, 1.0), 10);
    }

    #[test]
    fn jittered_batch_size_only_adds_transactions() {
        let mut rng = JitterRng::new(42);
        let mut saw_base = false;
        let mut saw_max = false;

        for _ in 0..2_000 {
            let size = jittered_batch_size(10, 0.5, &mut rng);
            assert!((10..=15).contains(&size));
            if size == 10 {
                saw_base = true;
            }
            if size == 15 {
                saw_max = true;
            }
        }

        assert!(saw_base, "should sample the base account count");
        assert!(saw_max, "should sample the upper jitter bound");
    }

    #[test]
    fn relayer_targets_are_selected_by_submitter_index() {
        let targets = vec!["primary-0".to_string(), "primary-1".to_string()];

        assert_eq!(
            relayer_target_for(&targets, 0).as_deref(),
            Some("primary-0")
        );
        assert_eq!(
            relayer_target_for(&targets, 1).as_deref(),
            Some("primary-1")
        );
        assert_eq!(
            relayer_target_for(&targets, 2).as_deref(),
            Some("primary-0")
        );
        assert!(relayer_target_for(&[], 0).is_none());
    }

    #[tokio::test]
    async fn presigner_advances_each_slot_on_the_same_ring() {
        let mut batches = spawn_presigner(Sequential, 2, 2, NonZeroU64::MIN, 0.0, 1, 2);

        // Open each slot exactly once.
        let mut first = Vec::new();
        for position in 0..SLOT_COUNT {
            let batch = batches.recv().await.unwrap();
            assert_eq!(batch[0].value().key.position, position as u64);
            first.push(batch);
        }

        // Every successor must spend the key its predecessor authorized.
        for batch in first {
            let next = batches.recv().await.unwrap();
            assert_eq!(batch.len(), next.len());
            for (payment, successor) in batch.iter().zip(next) {
                let before = payment.value();
                let after = successor.value();
                assert_eq!(after.sender(), before.sender());
                assert_eq!(after.key.position, before.key.position + SLOT_COUNT as u64);
                assert_eq!(after.key.slot(), before.key.slot());
                assert_eq!(Some(after.key.current), before.key.successor());
                assert!(successor.verify_signature(TRANSACTION_NAMESPACE));
            }
        }
    }

    #[tokio::test]
    async fn batch_size_is_independent_of_ring_length() {
        let mut batches = spawn_presigner(Sequential, 2, 5, NonZeroU64::MIN, 0.0, 1, 2);

        // Each batch wraps twice. The next one resumes at the other wallet.
        let first = batches.recv().await.unwrap();
        let next = batches.recv().await.unwrap();
        assert_eq!(batch_positions(&first), [0, 0, 1, 1, 2]);
        assert_eq!(batch_positions(&next), [2, 3, 3, 4, 4]);
        assert_eq!(first[0].value().sender(), next[1].value().sender());
        assert_eq!(first[1].value().sender(), next[0].value().sender());
        assert!(
            first
                .iter()
                .chain(&next)
                .all(|tx| tx.verify_signature(TRANSACTION_NAMESPACE))
        );
    }

    #[tokio::test]
    async fn presigner_fills_a_bounded_queue() {
        let value = NonZeroU64::new(1).expect("non-zero value");
        let presigned_batches = 4;
        let mut batches = spawn_presigner(Sequential, 3, 3, value, 0.0, 1000, presigned_batches);

        // Take the first batch while the producer signs the next ones.
        let first = batches.recv().await.expect("first batch should be signed");
        assert_eq!(batch_positions(&first), vec![0, 0, 0]);

        // Check the capacity directly, independent of how long signing takes.
        assert_eq!(batches.max_capacity(), presigned_batches);
        tokio::time::timeout(Duration::from_secs(10), async {
            while batches.len() < presigned_batches {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("presigner did not fill the local queue");
        assert_eq!(batches.len(), presigned_batches);

        let second = batches.try_recv().expect("second batch should be ready");
        assert_eq!(batch_positions(&second), vec![1, 1, 1]);
    }

    fn batch_positions(batch: &[super::Tx]) -> Vec<u64> {
        batch
            .iter()
            .map(|transaction| transaction.value().key.position)
            .collect()
    }
}
