//! Starts a validator from a YAML config.

use crate::{
    config::{LoadedConfig, StartupModeConfig, load_deployer_config, load_local_config},
    evidence::{Evidence, InclusionProver},
    indexer::maybe_build_indexer,
    mac,
    state_reader::StateDbReader,
};
use commonware_codec::Encode;
use commonware_consensus::{
    simplex::elector::{Config as ElectorConfig, RoundRobin},
    types::{Epoch, TermLength, ViewDelta},
};
use commonware_cryptography_blake3::Blake3;
use commonware_formatting::hex;
use commonware_glue::stateful::{
    PruneConfig,
    db::SyncEngineConfig,
    probe::{Config as ProbeConfig, Probe},
};
use commonware_p2p::{
    AddressableManager as _, TrackedPeers,
    authenticated::{self, lookup},
};
use commonware_parallel::Rayon;
use commonware_runtime::{
    Quota, Runner as _, Strategizer as _, Supervisor as _,
    tokio::{
        telemetry::{self, Logs},
        tracing::Config as TracesConfig,
    },
};
use commonware_stream_wots_c::{Config as StreamConfig, WotsC};
use commonware_utils::{
    NZDuration, NZU64, NZUsize, Probability,
    ordered::{Quorum, Set},
};
use constantinople_engine::{
    CERTIFICATE_CHANNEL, Channels, Config as EngineConfig, Engine, MARSHAL_CHANNEL,
    MARSHAL_RESOLVER_CHANNEL, PROBE_CHANNEL, RESOLVER_CHANNEL, STATE_RESOLVER_CHANNEL, StartupMode,
    TRANSACTION_RESOLVER_CHANNEL, VOTE_CHANNEL, types::EngineCommitment,
};
use constantinople_mempool::webserver::{self, AccountReader, Mailbox};
use constantinople_primitives::{
    epoch::{Identity, PrivateKey, VoteTree},
    proposal::{MAXIMUM_MESSAGE_SIZE, max_mac_transaction_bytes, max_transaction_bytes},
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

/// Views per leader term and the optimistic lookahead, set from the validator config before the
/// engine starts.
static LEADER_TERMS: OnceLock<(NonZeroU32, u64)> = OnceLock::new();

/// A round-robin elector whose term structure comes from the validator config.
#[derive(Clone)]
struct TermedRoundRobin(RoundRobin<Blake3>);

impl Default for TermedRoundRobin {
    fn default() -> Self {
        let (length, optimistic_views) = LEADER_TERMS
            .get()
            .copied()
            .expect("leader terms must be set before the engine starts");
        if length.get() == 1 {
            return Self(RoundRobin::default());
        }
        Self(RoundRobin::default().with_term(
            TermLength::new(length),
            NZDuration!(Duration::from_secs(12)),
            ViewDelta::new(optimistic_views),
        ))
    }
}

impl<S: commonware_cryptography::certificate::Scheme> ElectorConfig<S> for TermedRoundRobin {
    type Elector = <RoundRobin<Blake3> as ElectorConfig<S>>::Elector;

    fn build(self, participants: &Set<S::Name>) -> Self::Elector {
        self.0.build(participants)
    }
}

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

// SLH-DSA authenticates the handshake. Each cleartext frame uses a fresh WOTS+C key.
const fn network_upgrader(signer: PrivateKey) -> WotsC<PrivateKey> {
    WotsC::new(
        signer,
        StreamConfig {
            synchrony_bound: Duration::from_secs(5),
        },
    )
}

/// Bound every P2P channel mailbox by the shared channel budget.
///
/// Registration multiplies the burst by the retained-peer bound, so the budget
/// is divided across peers.
fn channel_quota(max_peers_per_set: NonZeroUsize, tracked_peer_sets: NonZeroUsize) -> Quota {
    let retained_peer_bound = max_peers_per_set
        .get()
        .checked_mul(tracked_peer_sets.get())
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
        leader_term_length,
        leader_optimistic_views,
        ingress_rayon_threads,
        ingress_permits,
        local_mac_admission_slots,
        mempool_propose_priority,
        propose_skip_final_refill,
        max_pool_bytes,
        state_page_cache_bytes,
        history_page_cache_bytes,
        otel,
        json_logs,
        deployer_managed,
        indexer,
        relayer,
    } = config;

    LEADER_TERMS
        .set((leader_term_length, leader_optimistic_views))
        .expect("leader terms must be set once");
    webserver::set_ingress_permits(ingress_permits);
    webserver::set_propose_priority(mempool_propose_priority);
    constantinople_application::consensus::set_propose_skip_final_refill(propose_skip_final_refill);

    let transaction_budget = if decoded.mac_committee.is_some() {
        max_mac_transaction_bytes(max_propose_bytes)
    } else {
        max_transaction_bytes(max_propose_bytes)
    }
    .expect("configured encoded block budget must be valid");

    let config_dir = config_path
        .parent()
        .expect("config file has no parent directory");
    let storage_dir = config_dir.join(&decoded.partition_prefix);
    let runtime_cfg = commonware_runtime::tokio::Config::new()
        .with_storage_directory(storage_dir)
        .with_worker_threads(NZUsize!(worker_threads));
    let runner = commonware_runtime::tokio::Runner::new(runtime_cfg);

    runner.start(|context| async move {
        telemetry::init(
            context.child("telemetry"),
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
        let ingress_strategy = if ingress_rayon_threads > 0 {
            context.child("ingress_pool").strategy(
                NonZeroUsize::new(ingress_rayon_threads)
                    .expect("ingress pool must have at least one thread"),
            )
        } else {
            strategy.clone()
        };
        info!(
            leader_term_length,
            leader_optimistic_views,
            ingress_rayon_threads,
            ingress_permits,
            local_mac_admission_slots = local_mac_admission_slots.get(),
            mempool_propose_priority,
            propose_skip_final_refill,
            "experiment knobs"
        );

        let max_peers_per_set = authenticated::peer_set_limit(
            decoded
                .primary_participants
                .iter()
                .chain(decoded.secondary_participants.iter()),
            &decoded.public_key,
        );
        let p2p_config = if deployer_managed {
            lookup::Config::recommended(
                network_upgrader(decoded.signer.clone()),
                b"constantinople",
                decoded.listen_bind,
                max_peers_per_set,
                MAXIMUM_MESSAGE_SIZE,
                NETWORK_MAILBOX_SIZE,
            )
        } else {
            lookup::Config::local(
                network_upgrader(decoded.signer.clone()),
                b"constantinople",
                decoded.listen_bind,
                max_peers_per_set,
                MAXIMUM_MESSAGE_SIZE,
                NETWORK_MAILBOX_SIZE,
            )
        };

        let quota = channel_quota(max_peers_per_set, p2p_config.tracked_peer_sets);

        let (mut network, mut oracle) = lookup::Network::new(context.child("p2p"), p2p_config);

        let mempool_drop_grace_blocks =
            default_mempool_drop_grace_blocks(decoded.primary_participants.len());
        oracle.track(
            0,
            TrackedPeers::new(decoded.primary_participants, decoded.secondary_participants),
        );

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
        let provider = decoded.schedule.clone();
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
        let mac_channel = (decoded.is_primary && decoded.mac_committee.is_some())
            .then(|| network.register(mac::CHANNEL, quota));
        let network_handle = network.start();

        let relayer_view = relayer
            .as_ref()
            .map(|_| crate::relayer::Observer::new(TermLength::new(leader_term_length)));
        let relayer_view_clock = relayer_view
            .as_ref()
            .map(|(_, view_clock)| view_clock.clone());
        let relayer_observer = relayer_view.map(|(observer, _)| observer);

        let mut mac_gate = None;
        let mac_service = if let Some(channel) = mac_channel {
            let peers = decoded.schedule.participants().clone();
            let setup = mac::Setup {
                coded: decoded.schedule.coded_macs(),
                me: peers
                    .index(&decoded.public_key)
                    .expect("primary belongs to committee"),
                peers,
                secret: decoded.tag_secret.expect("missing MAC channel key"),
                signer: decoded.report_secret.expect("missing report signer"),
                local: decoded.local_mac,
                committee: decoded
                    .mac_committee
                    .clone()
                    .expect("missing MAC committee"),
                partition: decoded.partition_prefix.clone(),
                key_cache_size: decoded.mac_key_cache,
                admission_slots: local_mac_admission_slots,
                transaction_budget,
            };
            let (admission, authorizer, gate, task) = mac::open(
                context.child("mac"),
                setup,
                channel,
                ingress_strategy.clone(),
            )
            .await;
            mac_gate = gate;
            Some((admission, authorizer, task))
        } else {
            None
        };

        let (mempool_mailbox, mempool_receiver) = Mailbox::channel(MEMPOOL_MAILBOX_SIZE);
        let account_reader: Arc<OnceLock<Arc<dyn AccountReader>>> = Arc::new(OnceLock::new());
        let mempool_actor = webserver::Actor::new(
            context.child("mempool"),
            webserver::Config {
                max_pool_bytes,
                max_propose_bytes: transaction_budget,
                namespace: constantinople_primitives::TRANSACTION_NAMESPACE,
                drop_grace_blocks: mempool_drop_grace_blocks,
                strategy: ingress_strategy,
            },
            mempool_mailbox.clone(),
            mempool_receiver,
            account_reader.clone(),
        );
        let is_primary = decoded.is_primary;

        // Only a relayer that does not vote records finalized blocks for inclusion evidence.
        let evidence =
            (!is_primary && relayer.is_some()).then(|| Evidence::new(&context.child("evidence")));
        let mempool_handle: Pin<Box<dyn Future<Output = ()> + Send>> = if is_primary {
            let listener = tokio::net::TcpListener::bind(http_listen)
                .await
                .expect("failed to bind mempool HTTP listener");
            info!(%http_listen, "mempool webserver listening");
            let (actor, reports) = match mac_service {
                Some((admission, authorizer, task)) => {
                    (mempool_actor.with_mac(admission, authorizer), task)
                }
                None => (
                    mempool_actor,
                    Box::pin(std::future::pending()) as CriticalTask,
                ),
            };
            let handle = actor.start(listener);
            Box::pin(async move {
                tokio::select! {
                    _ = handle => {},
                    () = reports => panic!("MAC report service exited"),
                }
            })
        } else if let Some(relayer_config) = relayer.clone() {
            let view_clock = relayer_view_clock.expect("relayer view clock exists");
            drop(mempool_actor);
            info!(%http_listen, "relayer webserver listening");
            Box::pin(crate::relayer::serve(crate::relayer::ServerConfig {
                listen: http_listen,
                relayer: relayer_config,
                macs: decoded.mac_enabled,
                local_macs: decoded.local_mac_enabled,
                account_reader: account_reader.clone(),
                inclusion_prover: evidence
                    .clone()
                    .map(|evidence| evidence as Arc<dyn InclusionProver>),
                view_clock,
                strategy: strategy.clone(),
                max_batch_bytes: transaction_budget,
            }))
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
            Blake3,
            VoteTree,
            TermedRoundRobin,
            Rayon,
            _,
            crate::relayer::Observer,
        >::new(
            context.child("engine"),
            EngineConfig {
                signer: decoded.signer,
                manager: oracle.clone(),
                blocker: oracle,
                schedule: decoded.schedule,
                input: mempool_mailbox.clone(),
                partition_prefix: decoded.partition_prefix,
                strategy,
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
                mac_committee: decoded.mac_committee,
                mac_gate,
                finalized_hook,
                finalized_transactions_hook: evidence.as_ref().map(Evidence::hook),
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
        if let Some(evidence) = &evidence {
            evidence.attach(engine.finalization_reader());
        }

        // Install the account reader as soon as the stateful actor attaches
        // its databases. Runs concurrently with engine.start so the HTTP
        // listener can come up immediately; account lookups return 503 until
        // the cell is populated.
        let subscribe_fut = engine.subscribe_databases_detached();
        let account_reader_setter = account_reader.clone();
        let _account_reader_setup = tokio::spawn(async move {
            let db = subscribe_fut.await;
            let reader: Arc<dyn AccountReader> = Arc::new(StateDbReader::new(db));
            let _ = account_reader_setter.set(reader);
            info!("account reader attached");
        });

        info!("starting engine");
        // Primaries report to the local mempool. Secondaries upload index data
        // from the finalized hook and do not need marshal updates here.
        let reporter: Option<Mailbox<EngineCommitment<Blake3, Identity>, Identity, Blake3>> =
            if is_primary {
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
    use super::{channel_quota, default_mempool_drop_grace_blocks, wait_for_critical_task_exit};
    use crate::indexer::indexer_critical_task;
    use commonware_cryptography::Signer as _;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _};
    use constantinople_primitives::epoch::PrivateKey as SigningKey;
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
            let config = commonware_p2p::authenticated::lookup::Config::local(
                super::network_upgrader(signer),
                b"constantinople",
                listen,
                max_peers,
                super::MAXIMUM_MESSAGE_SIZE,
                super::NETWORK_MAILBOX_SIZE,
            );
            let quota = channel_quota(max_peers, config.tracked_peer_sets);
            let retained_peers = max_peers.get() * config.tracked_peer_sets.get();
            let capacity = retained_peers * usize::try_from(quota.burst_size().get()).unwrap();
            assert!(capacity <= super::NETWORK_CHANNEL_MAILBOX_BUDGET);
            let (mut network, _) =
                commonware_p2p::authenticated::lookup::Network::new(context, config);
            for channel in constantinople_engine::CHANNELS {
                let _ = network.register(channel, quota);
            }
        });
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
                let task = |index: usize| {
                    context.child("critical").spawn(move |_| async move {
                        if index != exiting {
                            pending::<()>().await;
                        }
                    })
                };
                let indexer_task = indexer_critical_task(task(0), task(1));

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
