//! Starts a validator from a YAML config.

use crate::{
    config::{LoadedConfig, StartupModeConfig, load_deployer_config, load_local_config},
    indexer::maybe_build_indexer,
    state_reader::{BridgedAccountReader, serve_account_reads},
};
use commonware_codec::Encode;
use commonware_consensus::{simplex::elector::RoundRobin, types::Epoch};
use commonware_cryptography::{
    ChaCha20Poly1305, bls12381::primitives::variant::MinSig, certificate::ConstantProvider,
    sha256::Sha256,
};
use commonware_cryptography_curve25519::signing as ed25519;
use commonware_formatting::hex;
use commonware_glue::stateful::{
    PruneConfig,
    db::SyncEngineConfig,
    probe::{Config as ProbeConfig, Probe},
};
use commonware_p2p::{
    Ingress, Manager as _, TrackedPeers,
    authenticated::{self, discovery},
};
use commonware_parallel::Rayon;
use commonware_runtime::{
    Quota, Runner as _, Spawner as _, Strategizer as _, Supervisor as _, iouring,
    tokio::{telemetry::Logs, tracing::Config as TracesConfig},
};
use commonware_stream::{
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::{NZDuration, NZU64, NZUsize, Probability, TryCollect, ordered::Set, union};
use constantinople_engine::{
    CERTIFICATE_CHANNEL, Channels, Config as EngineConfig, Engine, MARSHAL_CHANNEL,
    MARSHAL_RESOLVER_CHANNEL, PROBE_CHANNEL, RESOLVER_CHANNEL, STATE_RESOLVER_CHANNEL, StartupMode,
    TRANSACTION_RESOLVER_CHANNEL, ThresholdScheme, VOTE_CHANNEL, types::EngineCommitment,
};
use constantinople_mempool::webserver::{self, AccountReader, Mailbox};
use constantinople_primitives::{
    PublicKeyCache,
    proposal::{MAXIMUM_MESSAGE_SIZE, max_transaction_bytes},
};
use std::{
    future::Future,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tracing::info;

const MEMPOOL_MAILBOX_SIZE: usize = 65_536;

/// Account lookups queued for the io_uring runtime. Lookups beyond it are
/// unavailable.
const ACCOUNT_READ_QUEUE_SIZE: usize = 256;

const STATE_SYNC_APPLY_BATCH_SIZE: NonZeroU64 = NZU64!(1024);
const PRUNE_CONFIG: PruneConfig = PruneConfig {
    maintenance_interval: NZUsize!(1024),
    retained_marshal_blocks: 1024,
    retained_qmdb_blocks: 32,
};
const PRUNABLE_ITEMS_PER_SECTION: NonZeroU64 = NZU64!(4_096);

const NETWORK_CHANNEL_MAILBOX_BUDGET: usize = 1_024;

/// Capacity of the p2p network's internal actor mailboxes. Inbound application
/// message capacity comes from the channel quotas.
const NETWORK_MAILBOX_SIZE: NonZeroUsize = NZUsize!(1_000);

pub(crate) type CriticalTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `task` on `sidecar` from the first poll until it exits, resuming
/// its panic, or until the returned future drops.
fn sidecar_task<F>(sidecar: tokio::runtime::Handle, task: F) -> CriticalTask
where
    F: Future<Output = ()> + Send + 'static,
{
    Box::pin(async move {
        let mut task = AbortOnDrop(sidecar.spawn(task));
        if let Err(error) = (&mut task.0).await
            && error.is_panic()
        {
            std::panic::resume_unwind(error.into_panic());
        }
    })
}

/// Returns the default finalized-block window before a proposed mempool batch
/// is marked dropped.
///
/// The window covers two full primary-validator rotations after the batch's
/// proposed height. This gives late-finalizing proposals time to land before
/// the submitting client retries the batch.
fn default_mempool_drop_grace_blocks(num_validators: usize) -> u64 {
    u64::try_from(num_validators)
        .expect("validator count must fit in u64")
        .checked_mul(2)
        .expect("mempool drop grace block count overflowed")
}

// Preserve the transport used by existing validators.
const fn network_upgrader(
    signer: ed25519::SigningKey,
) -> Cups<Sake<ed25519::SigningKey>, ChaCha20Poly1305> {
    Cups::new(
        Sake {
            signer,
            kem: sake::X25519,
            synchrony_bound: Duration::from_secs(5),
            max_handshake_age: Duration::from_secs(10),
            version: sake::Version::V0,
        },
        cups::Version::V0,
    )
}

/// Bound every P2P channel mailbox by the shared channel budget.
///
/// Registration multiplies the burst by the retained-peer bound, so the budget
/// is divided across peers.
fn channel_quota(
    max_peers_per_set: NonZeroUsize,
    tracked_peer_sets: NonZeroUsize,
    bootstrappers: usize,
) -> Quota {
    let retained_peer_bound = max_peers_per_set
        .get()
        .checked_mul(tracked_peer_sets.get())
        .and_then(|count| count.checked_add(bootstrappers))
        .expect("retained peer bound overflow");
    let channel_burst =
        u32::try_from((NETWORK_CHANNEL_MAILBOX_BUDGET / retained_peer_bound).max(1))
            .expect("network channel burst exceeds u32");
    Quota::per_second(NonZeroU32::MAX).allow_burst(
        NonZeroU32::new(channel_burst).expect("network channel burst must be non-zero"),
    )
}

pub fn run_local(peers_path: PathBuf, config_path: PathBuf) {
    let loaded = load_local_config(&peers_path, &config_path);
    run_with_config(loaded, config_path);
}

pub fn run_deployer(hosts_path: PathBuf, config_path: PathBuf) {
    let loaded = load_deployer_config(&hosts_path, &config_path);
    run_with_config(loaded, config_path);
}

fn run_with_config(config: LoadedConfig, config_path: PathBuf) {
    let LoadedConfig {
        decoded,
        startup,
        log_level,
        worker_threads,
        rayon_threads,
        http_listen,
        metrics_listen,
        max_propose_bytes,
        max_pool_bytes,
        state_page_cache_bytes,
        history_page_cache_bytes,
        public_key_cache_size,
        otel,
        json_logs,
        deployer_managed,
        indexer,
        relayer,
    } = config;

    let transaction_budget = max_transaction_bytes(max_propose_bytes)
        .expect("configured encoded block budget must be valid");

    let config_dir = config_path
        .parent()
        .expect("config file has no parent directory");
    let storage_dir = config_dir.join(&decoded.partition_prefix);

    // Consensus, p2p and storage run on the io_uring runtime. HTTP servers and
    // Store clients need a tokio reactor, so they run on this sidecar runtime.
    let runtime_cfg = iouring::Config::new()
        .with_storage_directory(storage_dir)
        .with_worker_threads(worker_threads);
    let sidecar = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .thread_stack_size(runtime_cfg.thread_stack_size())
        .enable_all()
        .thread_name("sidecar")
        .build()
        .expect("failed to build sidecar tokio runtime");
    let sidecar_handle = sidecar.handle().clone();
    let runner = iouring::Runner::new(runtime_cfg);

    runner.start(|context| async move {
        crate::telemetry::init(
            context.child("telemetry"),
            sidecar_handle.clone(),
            Logs {
                level: log_level.parse().expect("bad log_level in config"),
                json: json_logs,
            },
            Some(metrics_listen),
            otel.map(|(endpoint, rate)| TracesConfig {
                endpoint,
                name: hex(&decoded.public_key.encode()),
                rate: Probability::try_from(rate).expect("trace rate must be between zero and one"),
            }),
        );

        info!(
            validator = %hex(&decoded.public_key.encode()),
            listen_bind = %decoded.listen_bind,
            listen_advertise = %decoded.listen_advertise,
            http_listen = %http_listen,
            metrics_listen = %metrics_listen,
            "starting validator"
        );
        let strategy = context.strategy(NZUsize!(rayon_threads));
        let public_key_cache = PublicKeyCache::new(
            context.child("public_key_cache"),
            NonZeroUsize::new(public_key_cache_size)
                .expect("public_key_cache_size must be non-zero"),
        );

        let max_peers_per_set = authenticated::peer_set_limit(
            decoded
                .primary_participants
                .iter()
                .chain(&decoded.secondary_participants),
            &decoded.public_key,
        );
        let p2p_config = if deployer_managed {
            discovery::Config::recommended(
                network_upgrader(decoded.signer.clone()),
                b"constantinople",
                decoded.listen_bind,
                Ingress::Socket(decoded.listen_advertise),
                decoded.bootstrappers,
                max_peers_per_set,
                MAXIMUM_MESSAGE_SIZE,
                NETWORK_MAILBOX_SIZE,
            )
        } else {
            discovery::Config::local(
                network_upgrader(decoded.signer.clone()),
                b"constantinople",
                decoded.listen_bind,
                Ingress::Socket(decoded.listen_advertise),
                decoded.bootstrappers,
                max_peers_per_set,
                MAXIMUM_MESSAGE_SIZE,
                NETWORK_MAILBOX_SIZE,
            )
        };

        let quota = channel_quota(
            max_peers_per_set,
            p2p_config.tracked_peer_sets,
            p2p_config.bootstrappers.len(),
        );

        let (mut network, mut oracle) = discovery::Network::new(context.child("p2p"), p2p_config);

        let mempool_drop_grace_blocks =
            default_mempool_drop_grace_blocks(decoded.primary_participants.len());
        let primary: Set<ed25519::VerifyingKey> = decoded
            .primary_participants
            .into_iter()
            .try_collect()
            .unwrap();
        let secondary: Set<ed25519::VerifyingKey> = decoded
            .secondary_participants
            .into_iter()
            .try_collect()
            .unwrap();
        oracle.track(0, TrackedPeers::new(primary, secondary));

        let channels = Channels {
            votes: network.register(VOTE_CHANNEL, quota),
            certificates: network.register(CERTIFICATE_CHANNEL, quota),
            resolver: network.register(RESOLVER_CHANNEL, quota),
            marshal: network.register(MARSHAL_CHANNEL, quota),
            marshal_resolver: network.register(MARSHAL_RESOLVER_CHANNEL, quota),
            state_resolver: network.register(STATE_RESOLVER_CHANNEL, quota),
            transaction_resolver: network.register(TRANSACTION_RESOLVER_CHANNEL, quota),
        };
        let probe_network = network.register(PROBE_CHANNEL, quota);
        let provider =
            ConstantProvider::new(ThresholdScheme::<ed25519::VerifyingKey, MinSig>::verifier(
                &union(b"constantinople", b"_CONSENSUS"),
                decoded.dkg_output.players().clone(),
                decoded.dkg_output.public().clone(),
            ));
        let (probe, probe_mailbox) = Probe::new(ProbeConfig {
            context: context.child("probe"),
            provider,
            strategy: strategy.clone(),
            mailbox_size: NZUsize!(32),
            blocker: oracle.clone(),
            minimum_epoch: Epoch::zero(),
            retry_timeout: NZDuration!(Duration::from_secs(1)),
        });
        let probe_handle = probe.start(probe_network);
        let probe_handle: CriticalTask = Box::pin(async move {
            let _ = probe_handle.await;
        });
        let network_handle = network.start();

        let relayer_view = relayer.as_ref().map(|_| crate::relayer::Observer::new());
        let relayer_view_clock = relayer_view
            .as_ref()
            .map(|(_, view_clock)| view_clock.clone());
        let relayer_observer = relayer_view.map(|(observer, _)| observer);

        let (mempool_mailbox, mempool_receiver) =
            Mailbox::channel(MEMPOOL_MAILBOX_SIZE, sidecar_handle.clone());
        let account_reader: Arc<OnceLock<Arc<dyn AccountReader>>> = Arc::new(OnceLock::new());
        let mempool_actor = webserver::Actor::new(
            context.child("mempool"),
            webserver::Config {
                max_pool_bytes,
                max_propose_bytes: transaction_budget,
                namespace: constantinople_primitives::TRANSACTION_NAMESPACE,
                drop_grace_blocks: mempool_drop_grace_blocks,
                strategy: strategy.clone(),
                public_key_cache: public_key_cache.clone(),
            },
            mempool_mailbox.clone(),
            mempool_receiver,
            account_reader.clone(),
        );
        let is_primary = decoded.share.is_some();
        let mempool_handle: CriticalTask = if is_primary {
            // A listener registers with the reactor of the runtime that binds it.
            let listener = sidecar_handle
                .spawn(tokio::net::TcpListener::bind(http_listen))
                .await
                .expect("mempool HTTP listener bind task failed")
                .expect("failed to bind mempool HTTP listener");
            info!(%http_listen, "mempool webserver listening");
            let handle = mempool_actor.start(listener, sidecar_handle.clone());
            Box::pin(async move {
                let _ = handle.await;
            })
        } else if let Some(relayer_config) = relayer.clone() {
            let view_clock = relayer_view_clock.expect("relayer view clock exists");
            drop(mempool_actor);
            info!(%http_listen, "relayer webserver listening");
            sidecar_task(
                sidecar_handle.clone(),
                crate::relayer::serve(crate::relayer::ServerConfig {
                    listen: http_listen,
                    relayer: relayer_config,
                    account_reader: account_reader.clone(),
                    view_clock,
                    strategy: strategy.clone(),
                    max_batch_bytes: transaction_budget,
                }),
            )
        } else {
            info!("secondary node: skipping mempool webserver");
            drop(mempool_actor);
            Box::pin(std::future::pending())
        };

        let startup = match startup {
            StartupModeConfig::MarshalSync => StartupMode::MarshalSync,
            StartupModeConfig::StateSync => StartupMode::StateSync,
        };
        let startup_mode = match &startup {
            StartupMode::MarshalSync => "marshal_sync",
            StartupMode::StateSync => "state_sync",
        };
        info!(startup_mode, "requested validator startup mode");

        // Build the indexer wiring up-front. This consumes `indexer` from the
        // loaded config and returns `None` for primaries or validators that
        // did not declare an `indexer` block.
        let indexer_partition_prefix = decoded.partition_prefix.clone();
        let indexer_handle = maybe_build_indexer(
            context.child("indexer"),
            sidecar_handle.clone(),
            is_primary,
            indexer,
            &indexer_partition_prefix,
        )
        .await
        .expect("failed to configure indexer Store client");
        let finalized_hook = indexer_handle
            .as_ref()
            .map(|indexer| indexer.finalized_hook.clone());

        info!("initializing engine");
        let engine = Engine::<
            _,
            _,
            _,
            _,
            Sha256,
            MinSig,
            RoundRobin<Sha256>,
            Rayon,
            _,
            crate::relayer::Observer,
        >::new(
            context.child("engine"),
            EngineConfig {
                signer: decoded.signer,
                manager: oracle.clone(),
                blocker: oracle,
                namespace: b"constantinople".to_vec(),
                output: decoded.dkg_output,
                share: decoded.share,
                input: mempool_mailbox.clone(),
                partition_prefix: decoded.partition_prefix,
                strategy,
                public_key_cache,
                startup,
                allow_state_sync: indexer_handle.is_none(),
                sync_config: production_sync_config(),
                prune_config: Some(PRUNE_CONFIG),
                genesis_leader: decoded.genesis_leader,
                transaction_namespace: constantinople_primitives::TRANSACTION_NAMESPACE,
                block_codec: Default::default(),
                prunable_items_per_section: PRUNABLE_ITEMS_PER_SECTION,
                state_page_cache_bytes,
                history_page_cache_bytes,
                probe: Some(probe_mailbox.clone()),
                simplex_observer: relayer_observer,
                finalized_hook,
            },
        )
        .await;

        if let Some(indexer) = &indexer_handle {
            indexer.validate_startup(engine.startup_processed_height());
            assert!(
                indexer
                    .finalizations
                    .set(engine.finalization_reader())
                    .is_ok(),
                "finalization reader must be installed exactly once"
            );
        }

        // Install the account reader as soon as the stateful actor attaches
        // its databases. Runs concurrently with engine.start so the HTTP
        // listener can come up immediately; account lookups return 503 until
        // the cell is populated. Lookups from HTTP handlers on the sidecar are
        // answered on this runtime, which owns the database's storage.
        let subscribe_fut = engine.subscribe_databases_detached();
        let account_reader_setter = account_reader.clone();
        let (bridged_reader, account_requests) =
            BridgedAccountReader::channel(ACCOUNT_READ_QUEUE_SIZE);
        let _account_reader = context
            .child("account_reader")
            .spawn(move |context| async move {
                let db = subscribe_fut.await;
                let reader: Arc<dyn AccountReader> = Arc::new(bridged_reader);
                let _ = account_reader_setter.set(reader);
                info!("account reader attached");
                serve_account_reads(context, db, account_requests).await;
            });

        info!("starting engine");
        // Primaries report to the local mempool. Secondaries upload index data
        // from the finalized hook and do not need marshal updates here.
        let reporter: Option<
            Mailbox<EngineCommitment<Sha256, ed25519::VerifyingKey>, ed25519::VerifyingKey, Sha256>,
        > = if is_primary {
            Some(mempool_mailbox.clone())
        } else {
            None
        };
        let engine_handle = engine.start(channels, reporter);

        wait_for_critical_task_exit(
            Some(probe_handle),
            indexer_handle.map(|indexer| indexer.critical_task),
            engine_handle,
            mempool_handle,
            network_handle,
        )
        .await;
    });

    // The sidecar outlives the io_uring runtime, so its servers and Store
    // clients stop only after consensus has.
    drop(sidecar);
}

async fn wait_for_critical_task_exit<E, M, N>(
    probe_handle: Option<CriticalTask>,
    indexer_handle: Option<CriticalTask>,
    engine_handle: E,
    mempool_handle: M,
    network_handle: N,
) where
    E: Future,
    M: Future,
    N: Future,
{
    let mut probe_handle = probe_handle.unwrap_or_else(|| Box::pin(std::future::pending()));
    let mut indexer_handle = indexer_handle.unwrap_or_else(|| Box::pin(std::future::pending()));
    tokio::select! {
        _ = probe_handle.as_mut() => tracing::warn!("probe exited"),
        _ = indexer_handle.as_mut() => panic!("critical indexer task exited"),
        _ = engine_handle => tracing::warn!("engine exited"),
        _ = mempool_handle => tracing::warn!("mempool exited"),
        _ = network_handle => tracing::warn!("network exited"),
    }
}

const fn production_sync_config() -> SyncEngineConfig {
    SyncEngineConfig {
        fetch_batch_size: NZU64!(1024),
        apply_batch_size: STATE_SYNC_APPLY_BATCH_SIZE,
        max_outstanding_requests: NZUsize!(8),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        channel_quota, default_mempool_drop_grace_blocks, sidecar_task, wait_for_critical_task_exit,
    };
    use crate::indexer::indexer_critical_task;
    use commonware_cryptography::Signer as _;
    use commonware_cryptography_curve25519::signing::SigningKey;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _};
    use std::{future::pending, time::Duration};

    #[test]
    fn mempool_drop_grace_defaults_to_twice_validator_count() {
        assert_eq!(default_mempool_drop_grace_blocks(1), 2);
        assert_eq!(default_mempool_drop_grace_blocks(4), 8);
        assert_eq!(default_mempool_drop_grace_blocks(50), 100);
    }

    #[test]
    fn p2p_channel_registration_has_bounded_capacity() {
        commonware_runtime::tokio::Runner::default().start(|context| async move {
            let signer = SigningKey::from_seed(0);
            let participants: Vec<_> = (0..5)
                .map(|seed| SigningKey::from_seed(seed).public_key())
                .collect();
            let max_peers = commonware_p2p::authenticated::peer_set_limit(
                participants.iter(),
                &signer.public_key(),
            );
            let listen = "127.0.0.1:0".parse().expect("listen address");
            let config = commonware_p2p::authenticated::discovery::Config::local(
                super::network_upgrader(signer),
                b"constantinople",
                listen,
                commonware_p2p::Ingress::Socket(listen),
                Vec::new(),
                max_peers,
                super::MAXIMUM_MESSAGE_SIZE,
                super::NETWORK_MAILBOX_SIZE,
            );
            let quota = channel_quota(
                max_peers,
                config.tracked_peer_sets,
                config.bootstrappers.len(),
            );
            let retained_peers =
                max_peers.get() * config.tracked_peer_sets.get() + config.bootstrappers.len();
            let capacity = retained_peers * usize::try_from(quota.burst_size().get()).unwrap();
            assert!(capacity <= super::NETWORK_CHANNEL_MAILBOX_BUDGET);
            let (mut network, _) =
                commonware_p2p::authenticated::discovery::Network::new(context, config);
            for channel in constantinople_engine::CHANNELS {
                let _ = network.register(channel, quota);
            }
        });
    }

    #[tokio::test]
    async fn sidecar_task_resumes_a_panic() {
        let task = sidecar_task(tokio::runtime::Handle::current(), async {
            panic!("sidecar task failed");
        });
        let error = tokio::spawn(task)
            .await
            .expect_err("the sidecar panic must reach its critical task");
        assert!(error.is_panic());
    }

    #[tokio::test]
    async fn dropped_sidecar_task_aborts_its_task() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (alive_tx, alive_rx) = tokio::sync::oneshot::channel::<()>();
        let mut task = sidecar_task(tokio::runtime::Handle::current(), async move {
            let _alive = alive_tx;
            let _ = started_tx.send(());
            pending::<()>().await;
        });

        // The task starts only once its critical future is polled.
        assert!(futures::poll!(task.as_mut()).is_pending());
        started_rx.await.expect("sidecar task starts");
        drop(task);
        assert!(
            alive_rx.await.is_err(),
            "dropping the critical future aborts the task"
        );
    }

    #[tokio::test]
    async fn completed_setup_task_is_not_a_runtime_exit_condition() {
        let setup_task = tokio::spawn(async {});
        setup_task.await.expect("setup task should complete");

        let result = tokio::time::timeout(
            Duration::from_millis(10),
            wait_for_critical_task_exit(
                None,
                None,
                pending::<()>(),
                pending::<()>(),
                pending::<()>(),
            ),
        )
        .await;

        assert!(
            result.is_err(),
            "completed setup work must not terminate the validator runtime",
        );
    }
    #[test]
    fn indexer_critical_task_exit_fails_the_runtime() {
        for exiting in 0..2 {
            commonware_runtime::tokio::Runner::default().start(|context| async move {
                let cert_task = tokio::spawn(async move {
                    if exiting != 0 {
                        pending::<()>().await;
                    }
                });
                let finalized_task = context.child("critical").spawn(move |_| async move {
                    if exiting != 1 {
                        pending::<()>().await;
                    }
                });
                let indexer_task = indexer_critical_task(cert_task, finalized_task);

                let runtime = tokio::spawn(wait_for_critical_task_exit(
                    None,
                    Some(indexer_task),
                    pending::<()>(),
                    pending::<()>(),
                    pending::<()>(),
                ));
                let error = tokio::time::timeout(Duration::from_secs(1), runtime)
                    .await
                    .expect("indexer failure returns promptly")
                    .expect_err("indexer failure must panic the runtime");
                assert!(error.is_panic());
            });
        }
    }
}
