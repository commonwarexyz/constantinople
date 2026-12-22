//! Marshal and the databases span epochs. Each Simplex instance owns one voting
//! tree and its durable journal.

use crate::{
    application::{EngineApplication, EngineReporter},
    block::ApplicationBlock,
    epochs::{Boundary, Epochs},
    shard_filter::ShardFilter,
    types::*,
};
use commonware_coding::Config as CodingConfig;
use commonware_consensus::{
    Reporter, Reporters,
    simplex::{
        self,
        config::{Floor as SimplexFloor, ForwardPolicy, SkipBudget, SkipPolicy},
        elector::{Config as Elector, Elector as _},
        marshal::{
            self, Update,
            coding::{Marshaled, MarshaledConfig, shards, types::coding_config_for_participants},
            core::Actor as MarshalActor,
            resolver::p2p as marshal_resolver,
        },
    },
    types::{Epoch, FixedEpocher, ViewDelta},
};
use commonware_cryptography::{
    Committable, Digest, Digested, Hasher, PublicKey, Signer, certificate::Provider,
};
use commonware_glue::stateful::{
    Config as StatefulConfig, PruneConfig, Stateful, SyncPlan,
    db::{ManagedDb, Publisher, SyncEngineConfig, p2p as qmdb_resolver},
};
use commonware_macros::boxed;
use commonware_p2p::{Blocker, Provider as PeerProvider, Receiver, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{
    BLOB_PAGE_SIZE, Clock, ContextCell, Handle, Metrics, Network, Spawner, Storage,
    buffer::paged::{self, CacheRef},
    spawn_cell,
};
use commonware_storage::{
    archive::{prunable, prunable::Archive as PrunableArchive},
    journal::{
        authenticated::{Config as MerkleConfig, ResidentHeight},
        contiguous::{
            fixed::Config as FixedJournalConfig, variable::Config as VariableJournalConfig,
        },
    },
    mmr,
    qmdb::{current::unordered::fixed::Config as FixedConfig, keyless::fixed as keyless_fixed},
    translator::EightCap,
};
use commonware_utils::{NZDuration, NZU64, NZUsize, NonZeroDuration, non_empty_range};
use constantinople_application::consensus::{
    Application, StateSyncTarget, TransactionHistoryTarget,
};
use constantinople_mempool::TransactionSource;
use constantinople_primitives::{
    BlockCfg,
    epoch::{EPOCH_LENGTH, EpochConfig, Schedule, VoteScheme},
};
use futures::future::try_join_all;
use rand::CryptoRng;
use std::{
    num::NonZero,
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::{error, info, warn};

const MAILBOX_SIZE: NonZero<usize> = NZUsize!(1024);
const ACTIVITY_TIMEOUT: ViewDelta = ViewDelta::new(256);
const FREEZER_VALUE_COMPRESSION: Option<u8> = None;
const REPLAY_BUFFER: NonZero<usize> = NZUsize!(8 * 1024 * 1024);
const WRITE_BUFFER: NonZero<usize> = NZUsize!(1024 * 1024);

// State writes span many consecutive accounts. A larger page amortizes checksum
// and cache updates. The page size is part of the journal's on-disk format.
const STATE_PAGE_SIZE: u32 = 32 * 1024;

const ITEMS_PER_BLOB: NonZero<u64> = NZU64!(1_048_576 * 25);
const MAX_REPAIR: NonZero<usize> = NZUsize!(200);
pub const MAX_PENDING_ACKS: NonZero<usize> = NZUsize!(4);
const WITNESS_ITEMS_PER_SECTION: NonZero<u64> = NZU64!(65_536);
const SHARD_PEER_BUFFER_SIZE: NonZero<usize> = NZUsize!(64);

const DB_WRITE_BUFFER: NonZero<usize> = NZUsize!(8 * 1024 * 1024);
const STATE_SYNC_TIMEOUT: Duration = Duration::from_secs(2);
const STATE_SYNC_RETRY: Duration = Duration::from_millis(100);

/// Vote channel id.
pub const VOTE_CHANNEL: u64 = 0;
/// Certificate channel id.
pub const CERTIFICATE_CHANNEL: u64 = 1;
/// Simplex resolver channel id.
pub const RESOLVER_CHANNEL: u64 = 2;
/// Marshal shard channel id.
pub const MARSHAL_CHANNEL: u64 = 3;
/// Marshal backfill resolver channel id.
pub const MARSHAL_RESOLVER_CHANNEL: u64 = 4;
/// State database sync resolver channel id.
pub const STATE_RESOLVER_CHANNEL: u64 = 5;
/// Transaction history database sync resolver channel id.
pub const TRANSACTION_RESOLVER_CHANNEL: u64 = 6;
/// State-sync probe channel id.
pub const PROBE_CHANNEL: u64 = 7;

/// All channel ids used by the engine, including the state-sync probe.
pub const CHANNELS: [u64; 8] = [
    VOTE_CHANNEL,
    CERTIFICATE_CHANNEL,
    RESOLVER_CHANNEL,
    MARSHAL_CHANNEL,
    MARSHAL_RESOLVER_CHANNEL,
    STATE_RESOLVER_CHANNEL,
    TRANSACTION_RESOLVER_CHANNEL,
    PROBE_CHANNEL,
];

/// Registered physical channels required by the engine.
#[derive(Debug)]
pub struct Channels<P, S, R>
where
    P: PublicKey,
    S: Sender<Name = P>,
    R: Receiver<Name = P>,
{
    pub votes: (S, R),
    pub certificates: (S, R),
    pub resolver: (S, R),
    pub marshal: (S, R),
    pub marshal_resolver: (S, R),
    pub state_resolver: (S, R),
    pub transaction_resolver: (S, R),
}

/// Requested engine startup behavior.
///
/// The engine resolves this request against its durable [`SyncPlan`]. A state-sync
/// request only probes for a floor when the plan determines state sync is needed.
pub enum StartupMode {
    /// Recover consensus and application state from local storage.
    MarshalSync,
    /// Request state sync from peers when required by the durable sync plan.
    StateSync,
}

pub struct Config<C, M, B, V, St, I, H, O>
where
    C: Signer,
    M: PeerProvider<Name = C::PublicKey>,
    B: Blocker<Name = C::PublicKey>,
    V: EpochConfig,
    St: Strategy,
    H: Hasher,
    O: Reporter<Activity = EngineActivity<C::PublicKey, V, H>>,
{
    pub signer: C,
    pub manager: M,
    pub blocker: B,
    pub schedule: Schedule<C::PublicKey, V>,
    pub input: I,
    pub partition_prefix: String,
    pub strategy: St,
    pub startup: StartupMode,
    /// Whether requested or interrupted peer state sync may skip local execution.
    pub allow_state_sync: bool,
    pub sync_config: SyncEngineConfig,
    pub prune_config: Option<PruneConfig>,
    pub genesis_leader: C::PublicKey,
    pub transaction_namespace: &'static [u8],
    pub block_codec: BlockCfg,
    pub prunable_items_per_section: NonZero<u64>,
    /// Capacity in bytes of the state QMDB page cache. Size it for the active accounts.
    pub state_page_cache_bytes: usize,
    /// Capacity in bytes of the page cache shared by everything outside state:
    /// the finalized block, finalization, and marshal archives, the transaction
    /// history witness journal, and the simplex vote journal. Separate from the
    /// state cache so backfill and replay scans cannot evict its working set.
    pub history_page_cache_bytes: usize,
    pub probe: Option<EngineProbeMailbox<H, C::PublicKey, V>>,
    /// Optional external observer of the simplex activity stream. The marshal
    /// reporter is always wired up, and this slot fans out alongside it via
    /// [`commonware_consensus::Reporters`]. Passing `None` forwards activity to
    /// marshal only.
    pub simplex_observer: Option<O>,
    /// Optional hook that observes finalized blocks after local database
    /// application and before state pruning.
    pub finalized_hook: Option<EngineFinalizedHook<H, C::PublicKey>>,
    /// Optional hook that observes each finalized block with only the
    /// transaction-history range it appended. A node that installs it alone
    /// captures nothing else and never fails finalization over the capture.
    pub finalized_transactions_hook: Option<EngineFinalizedTransactionsHook<H, C::PublicKey>>,
}

/// Fully assembled validator engine.
pub struct Engine<E, C, M, B, H, V, L, St, I, O>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage + Network,
    C: Signer,
    M: PeerProvider<Name = C::PublicKey>,
    B: Blocker<Name = C::PublicKey>,
    H: Hasher,
    V: EpochConfig,
    L: Elector<VoteScheme<C::PublicKey, V>> + Default,
    St: Strategy,
    I: TransactionSource<EngineCommitment<H, C::PublicKey>, C::PublicKey, H> + Clone + Sync,
    O: Reporter<Activity = EngineActivity<C::PublicKey, V, H>>,
{
    context: ContextCell<E>,
    signer: C,
    manager: M,
    blocker: B,
    state_resolver: StateResolverActor<E, C::PublicKey, M, B, H, St>,
    transaction_resolver: TransactionResolverActor<E, C::PublicKey, M, B, H, St>,
    replay: EngineApplication<E, H, C::PublicKey, V, I, St>,
    stateful: StatefulApp<E, H, C::PublicKey, V, I, St>,
    stateful_mailbox: AppMailbox<E, H, C::PublicKey, V, I, St>,
    shards: ShardsEngine<E, B, M, H, C::PublicKey, V, St>,
    shard_mailbox: ShardsMailbox<H, C::PublicKey>,
    coding_config: CodingConfig,
    backfill_timeout: NonZeroDuration,
    backfill_retry_delay: Duration,
    #[expect(
        clippy::type_complexity,
        reason = "marshal actor type is inherently complex"
    )]
    marshal: MarshalActor<
        E,
        EngineVariant<H, C::PublicKey>,
        SchemeProvider<C::PublicKey, V>,
        PrunableArchive<EightCap, E, H::Digest, EngineFinalization<C::PublicKey, V, H>>,
        PrunableArchive<EightCap, E, H::Digest, CodingBlock<H, C::PublicKey>>,
        FixedEpocher,
        St,
    >,
    marshal_mailbox: EngineMarshalMailbox<H, C::PublicKey, V>,
    startup_processed_height: u64,
    #[cfg(all(test, feature = "test-utils"))]
    startup_sync_floor: Option<EngineFinalization<C::PublicKey, V, H>>,
    #[cfg(all(test, feature = "test-utils"))]
    genesis_commitment: EngineCommitment<H, C::PublicKey>,
    epochs: Epochs<E, H, C::PublicKey, V>,
    #[expect(
        clippy::type_complexity,
        reason = "Simplex shares the engine type parameters"
    )]
    simplex: Box<
        dyn Fn(
                E,
                Epoch,
                SimplexFloor<VoteScheme<C::PublicKey, V>, EngineCommitment<H, C::PublicKey>>,
            ) -> SimplexEngine<E, B, H, C::PublicKey, V, L, St, I, O>
            + Send,
    >,
}

impl<E, C, M, B, H, V, L, St, I, O> Engine<E, C, M, B, H, V, L, St, I, O>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage + Network,
    C: Signer,
    M: PeerProvider<Name = C::PublicKey>,
    B: Blocker<Name = C::PublicKey>,
    H: Hasher,
    V: EpochConfig,
    L: Elector<VoteScheme<C::PublicKey, V>> + Default,
    St: Strategy,
    I: TransactionSource<EngineCommitment<H, C::PublicKey>, C::PublicKey, H> + Clone + Sync,
    O: Reporter<Activity = EngineActivity<C::PublicKey, V, H>>,
{
    /// Returns the durable processed height recovered before the engine starts.
    /// Genesis and an empty processed history both return zero.
    pub const fn startup_processed_height(&self) -> u64 {
        self.startup_processed_height
    }

    /// Returns a handle for reading finalization certificates stored by marshal.
    pub fn finalization_reader(&self) -> FinalizationReader<H, C::PublicKey, V> {
        FinalizationReader::new(self.marshal_mailbox.clone(), self.epochs.schedule.clone())
    }

    #[cfg(all(test, feature = "test-utils"))]
    pub(crate) const fn startup_epoch(&self) -> Epoch {
        self.epochs.epoch
    }

    #[cfg(all(test, feature = "test-utils"))]
    pub(crate) fn marshal_mailbox(&self) -> EngineMarshalMailbox<H, C::PublicKey, V> {
        self.marshal_mailbox.clone()
    }

    #[cfg(all(test, feature = "test-utils"))]
    pub(crate) fn startup_sync_floor(&self) -> Option<EngineFinalization<C::PublicKey, V, H>> {
        self.startup_sync_floor.clone()
    }

    #[cfg(all(test, feature = "test-utils"))]
    pub(crate) const fn genesis_commitment(&self) -> EngineCommitment<H, C::PublicKey> {
        self.genesis_commitment
    }

    /// Returns the state database once the stateful actor has initialized it.
    /// Blocks until the database is ready.
    pub async fn subscribe_databases(&self) -> StateSyncDb<E, H, St> {
        self.stateful_mailbox.subscribe_databases().await.0
    }

    /// Returns a standalone future that resolves to the state database once
    /// the stateful actor has initialized it.
    ///
    /// Unlike [`subscribe_databases`](Self::subscribe_databases), the returned
    /// future borrows nothing from `self`, so callers can poll it concurrently
    /// with [`start`](Self::start) (which consumes the engine).
    pub fn subscribe_databases_detached(
        &self,
    ) -> impl std::future::Future<Output = StateSyncDb<E, H, St>> + Send + 'static {
        let mailbox = self.stateful_mailbox.clone();
        async move { mailbox.subscribe_databases().await.0 }
    }

    /// Uses the execution strategy for block signature checks as well.
    #[boxed]
    pub async fn new(context: E, config: Config<C, M, B, V, St, I, H, O>) -> Self {
        let signatures = config.strategy.clone();
        Self::with_pipeline(context, config, signatures, 0).await
    }

    /// Use a separate signature strategy. The shard window sets a lower bound
    /// on both buffered shards per peer and block reconstruction records.
    /// Zero keeps the default capacities.
    #[boxed]
    pub async fn with_pipeline(
        context: E,
        config: Config<C, M, B, V, St, I, H, O>,
        signatures: St,
        shard_window: usize,
    ) -> Self {
        let state_page_cache = page_cache("state", config.state_page_cache_bytes, STATE_PAGE_SIZE);
        let history_page_cache =
            page_cache("history", config.history_page_cache_bytes, BLOB_PAGE_SIZE);
        let epocher = FixedEpocher::new(NZU64!(EPOCH_LENGTH));
        let provider = config.schedule;

        // Publish both databases at the same applied height. Each resolver serves only its member.
        let (snapshot_publisher, snapshots) =
            Publisher::<Snapshots<E, H, St>>::new(&context.child("snapshots"));
        let (state_snapshots, transaction_snapshots) = snapshots.members();
        let (state_resolver, state_sync_resolver) =
            StateResolverActor::<_, C::PublicKey, _, _, H, St>::new(
                context.child("state_resolver"),
                qmdb_resolver::Config {
                    peer_provider: config.manager.clone(),
                    blocker: config.blocker.clone(),
                    operation_codec_config: (),
                    mailbox_size: MAILBOX_SIZE,
                    me: Some(config.signer.public_key()),
                    fetch_timeout: NZDuration!(STATE_SYNC_TIMEOUT),
                    fetch_retry_delay: STATE_SYNC_RETRY,
                    priority_requests: false,
                    priority_responses: false,
                    max_serve_ops: NZU64!(4096),
                },
                state_snapshots,
            );
        let (transaction_resolver, transaction_sync_resolver) =
            TransactionResolverActor::<_, C::PublicKey, _, _, H, St>::new(
                context.child("transaction_resolver"),
                qmdb_resolver::Config {
                    peer_provider: config.manager.clone(),
                    blocker: config.blocker.clone(),
                    operation_codec_config: (),
                    mailbox_size: MAILBOX_SIZE,
                    me: Some(config.signer.public_key()),
                    fetch_timeout: NZDuration!(STATE_SYNC_TIMEOUT),
                    fetch_retry_delay: STATE_SYNC_RETRY,
                    priority_requests: false,
                    priority_responses: false,
                    max_serve_ops: NZU64!(4096),
                },
                transaction_snapshots,
            );
        let n_participants = u16::try_from(provider.participants().len())
            .expect("participant count must fit in u16");
        let coding_config = coding_config_for_participants(n_participants);
        let genesis_parent = EngineCommitment::<H, C::PublicKey>::from((
            H::Digest::EMPTY,
            H::Digest::EMPTY,
            H::Digest::EMPTY,
            coding_config,
        ));

        let prunable_items_per_section = config.prunable_items_per_section;
        let (finalizations_by_height, finalized_blocks) = futures::join!(
            init_finalizations_archive::<E, H, C::PublicKey, V>(
                &context,
                &history_page_cache,
                &config.partition_prefix,
                prunable_items_per_section,
                provider.participants().len(),
            ),
            init_finalized_blocks_archive::<E, H, C::PublicKey>(
                &context,
                &history_page_cache,
                &config.partition_prefix,
                &config.block_codec,
                prunable_items_per_section,
            ),
        );
        let transaction_db_config = transaction_db_config(
            &config.partition_prefix,
            &history_page_cache,
            config.strategy.clone(),
        );
        let stateful_partition_prefix = format!("{}_stateful", config.partition_prefix);
        let stateful_startup_context = context.child("stateful_startup");
        let mut startup_plan =
            SyncPlan::<E, VoteScheme<C::PublicKey, V>, EngineVariant<H, C::PublicKey>>::init(
                stateful_startup_context,
                stateful_partition_prefix.clone(),
                provider.certificate_codec_config_unbounded(),
            )
            .await;

        // The durable plan distinguishes normal recovery from peer state sync. Normal recovery
        // stays floorless so marshal restores its acknowledged progress. A requested or
        // interrupted state sync discovers a new floor.
        let state_sync_requested = matches!(&config.startup, StartupMode::StateSync);
        if startup_plan.should_sync(state_sync_requested) {
            assert!(
                config.allow_state_sync,
                "cannot start with a requested or interrupted state sync while full finalized history is required. Indexing requires continuous capture from genesis"
            );
            let finalization = config
                .probe
                .as_ref()
                .expect("state sync requires a probe mailbox")
                .subscribe()
                .await
                .expect("probe actor exited before selecting a state-sync floor");
            startup_plan = startup_plan.set_floor(finalization).await;
        }

        // Every startup derives the same genesis from the configured leader,
        // participant-derived coding config, and canonical empty-database roots.
        let genesis_block = constantinople_application::consensus::genesis_block_with_parent(
            &mut H::default(),
            config.genesis_leader.clone(),
            (commonware_consensus::types::View::zero(), genesis_parent),
            0,
            <StateDb<E, H, St> as ManagedDb<E>>::initial_sync_target(),
            <TransactionDb<E, H, St> as ManagedDb<E>>::initial_sync_target(),
        );
        let genesis_block =
            Digested::compute(EngineBlock::from(genesis_block), &config.strategy).await;
        let coded_genesis = Arc::new(
            EngineCodedBlock::encode(genesis_block, coding_config, &config.strategy).await,
        );
        let (application_state_target, application_transactions_target) =
            block_targets(coded_genesis.inner());

        #[cfg(all(test, feature = "test-utils"))]
        let startup_sync_floor = startup_plan.floor().cloned();
        let genesis_commitment = coded_genesis.commitment();
        let epochs = Epochs::recover(
            context.child("epochs"),
            &config.partition_prefix,
            provider.clone(),
            genesis_commitment,
            startup_plan.floor(),
        )
        .await;
        let marshal_start = startup_plan.marshal_start(coded_genesis);

        let (marshal, marshal_mailbox, marshal_floor) = MarshalActor::init(
            context.child("marshal"),
            finalizations_by_height,
            finalized_blocks,
            marshal::Config {
                provider: provider.clone(),
                epocher: epocher.clone(),
                start: marshal_start,
                partition_prefix: format!("{}_marshal", config.partition_prefix),
                mailbox_size: MAILBOX_SIZE,
                view_retention: ACTIVITY_TIMEOUT,
                prunable_items_per_section,
                page_cache: history_page_cache.clone(),
                replay_buffer: REPLAY_BUFFER,
                key_write_buffer: WRITE_BUFFER,
                value_write_buffer: WRITE_BUFFER,
                block_codec_config: config.block_codec.clone(),
                max_repair: MAX_REPAIR,
                max_pending_acks: MAX_PENDING_ACKS,
                strategy: config.strategy.clone(),
            },
        )
        .await;
        let startup_processed_height = marshal_floor
            .processed()
            .map_or(0, |processed| processed.height().get());
        if let Some(probe) = &config.probe {
            probe.attach(marshal_mailbox.clone());
        }

        // Size the reconstruction window for the elected leader policy.
        let elector = L::default();
        let optimistic_views = elector
            .clone()
            .build(provider.participants())
            .terms()
            .optimistic_views()
            .get();
        let (peer_buffer_size, records) = shard_windows(optimistic_views, shard_window);
        let (shards, shard_mailbox) = shards::Engine::new(
            context.child("shards"),
            shards::Config {
                verifier_provider: provider.clone(),
                blocker: config.blocker.clone(),
                block_codec_config: config.block_codec.clone(),
                strategy: config.strategy.clone(),
                mailbox_size: MAILBOX_SIZE,
                peer_buffer_size,
                records,
                peer_provider: config.manager.clone(),
            },
        );
        let application = EngineApplication::new(
            Application::new(
                context.child("application"),
                config.strategy.clone(),
                config.genesis_leader.clone(),
                genesis_parent,
                config.transaction_namespace,
                application_state_target,
                application_transactions_target,
            )
            .with_signature_strategy(signatures)
            .with_checkpoints(provider.checkpoints()),
            config.finalized_hook,
            config.finalized_transactions_hook,
        );
        let replay = application.clone();
        let (stateful, stateful_mailbox) = Stateful::new(
            context.child("stateful"),
            StatefulConfig {
                application,
                db_config: (
                    state_db_config(
                        &config.partition_prefix,
                        &state_page_cache,
                        config.strategy.clone(),
                    ),
                    transaction_db_config,
                ),
                provider: config.input,
                marshal: (marshal_mailbox.clone(), marshal_floor),
                mailbox_size: MAILBOX_SIZE,
                plan: startup_plan,
                resolvers: (state_sync_resolver, transaction_sync_resolver),
                snapshot_publisher,
                sync_config: config.sync_config,
                prune_config: config.prune_config,
                strategy: config.strategy.clone(),
            },
        );

        let application = Marshaled::new(
            context.child("application"),
            MarshaledConfig {
                application: stateful_mailbox.clone(),
                marshal: marshal_mailbox.clone(),
                shards: shard_mailbox.clone(),
                verifier_provider: provider.clone(),
                strategy: config.strategy.clone(),
                epocher,
            },
        );
        // Simplex activity reaches marshal through the marshaled application,
        // which retires its proposal gates on finalization before forwarding.
        // Reporting to the marshal mailbox directly would leak those gates.
        let simplex_reporter: SimplexReporter<E, H, C::PublicKey, V, I, St, O> =
            Reporters::from((application.clone(), config.simplex_observer));

        // Retain votes for late equivocation reports. The upstream wall-clock skip policy
        // avoids waiting on silent leaders while a quorum remains active.
        let blocker = config.blocker.clone();
        let simplex = Box::new(move |context: E, epoch: Epoch, floor| {
            simplex::Engine::new(
                context,
                simplex::Config {
                    scheme: provider
                        .verifier(epoch)
                        .expect("missing voting tree")
                        .as_ref()
                        .clone(),
                    elector: elector.clone(),
                    blocker: blocker.clone(),
                    automaton: application.clone(),
                    relay: application.clone(),
                    reporter: simplex_reporter.clone(),
                    track_historical_votes: true,
                    strategy: config.strategy.clone(),
                    partition: format!("{}_simplex_{epoch}", config.partition_prefix),
                    mailbox_size: MAILBOX_SIZE,
                    epoch,
                    floor,
                    views_per_section: NZU64!(1024),
                    replay_buffer: NZUsize!(1024 * 1024),
                    write_buffer: NZUsize!(1024 * 1024),
                    page_cache: history_page_cache.clone(),
                    leader_timeout: NZDuration!(Duration::from_secs(4)),
                    certification_timeout: Duration::from_secs(8),
                    timeout_retry: NZDuration!(Duration::from_secs(10)),
                    fetch_timeout: NZDuration!(Duration::from_secs(4)),
                    fetch_retry_delay: Duration::from_secs(4),
                    view_retention: ACTIVITY_TIMEOUT,
                    skip: SkipPolicy::Enabled {
                        timeout: Duration::from_secs(11),
                        budget: SkipBudget::Participants,
                    },
                    forward: ForwardPolicy::Disabled,
                },
            )
        });

        Self {
            context: ContextCell::new(context),
            signer: config.signer,
            manager: config.manager,
            blocker: config.blocker,
            state_resolver,
            transaction_resolver,
            replay,
            stateful,
            stateful_mailbox,
            shards,
            shard_mailbox,
            coding_config,
            backfill_timeout: NZDuration!(STATE_SYNC_TIMEOUT),
            backfill_retry_delay: Duration::from_millis(300),
            marshal,
            marshal_mailbox,
            startup_processed_height,
            #[cfg(all(test, feature = "test-utils"))]
            startup_sync_floor,
            #[cfg(all(test, feature = "test-utils"))]
            genesis_commitment,
            epochs,
            simplex,
        }
    }

    /// Set the response timeout and retry delay for Marshal backfill.
    /// Consensus and database sync use independent timers.
    pub const fn set_backfill_timing(&mut self, timeout: NonZeroDuration, retry_delay: Duration) {
        self.backfill_timeout = timeout;
        self.backfill_retry_delay = retry_delay;
    }

    /// Starts all engine actors on the provided channels.
    pub fn start<Sx, Rx, Rep>(
        mut self,
        channels: Channels<C::PublicKey, Sx, Rx>,
        reporter: Option<Rep>,
    ) -> Handle<()>
    where
        Sx: Sender<Name = C::PublicKey> + Send + 'static,
        Rx: Receiver<Name = C::PublicKey> + Send + 'static,
        Rep: Reporter<Activity = Update<ApplicationBlock<H, C::PublicKey>>>,
    {
        spawn_cell!(self.context, self.run(channels, reporter))
    }

    async fn run<Sx, Rx, Rep>(self, channels: Channels<C::PublicKey, Sx, Rx>, reporter: Option<Rep>)
    where
        Sx: Sender<Name = C::PublicKey>,
        Rx: Receiver<Name = C::PublicKey>,
        Rep: Reporter<Activity = Update<ApplicationBlock<H, C::PublicKey>>>,
    {
        let resolver_context = self.context.into_present();
        let marshal_resolver = marshal_resolver::init(
            resolver_context,
            marshal_resolver::Config {
                name: self.signer.public_key(),
                peer_provider: self.manager.clone(),
                blocker: self.blocker.clone(),
                mailbox_size: MAILBOX_SIZE,
                fetch_timeout: self.backfill_timeout,
                fetch_retry_delay: self.backfill_retry_delay,
                priority_requests: false,
                priority_responses: false,
            },
            channels.marshal_resolver,
        );

        let state_resolver_handle = self.state_resolver.start(channels.state_resolver);
        let transaction_resolver_handle = self
            .transaction_resolver
            .start(channels.transaction_resolver);
        let (marshal_sender, marshal_receiver) = channels.marshal;
        let marshal_receiver =
            ShardFilter::<_, _, H>::new(marshal_receiver, self.blocker.clone(), self.coding_config);
        let shard_handle = self.shards.start((marshal_sender, marshal_receiver));
        let stateful_handle = self.stateful.start();

        let reporter = reporter.map(EngineReporter::new);
        let reporters: EngineMarshalReporters<E, H, C::PublicKey, V, I, St, Rep> =
            EngineMarshalReporters::from((self.stateful_mailbox, reporter));
        let (boundary, deliveries) = Boundary::channel();
        let reporters = Reporters::from((self.replay, Reporters::from((reporters, boundary))));
        let marshal_handle = self
            .marshal
            .start(reporters, self.shard_mailbox, marshal_resolver);
        let simplex_handle = self.epochs.start(
            self.marshal_mailbox,
            deliveries,
            channels.votes,
            channels.certificates,
            channels.resolver,
            move |context, epoch, floor, votes, certificates, resolver| {
                (self.simplex)(context, epoch, floor).start(votes, certificates, resolver)
            },
        );

        if let Err(error) = try_join_all(vec![
            state_resolver_handle,
            transaction_resolver_handle,
            shard_handle,
            stateful_handle,
            marshal_handle,
            simplex_handle,
        ])
        .await
        {
            error!(?error, "engine task failed");
        } else {
            warn!("engine stopped");
        }
    }
}

// A follower can trail before or after consensus names a commitment.
// Keep room on both sides so a late handoff can reuse the shards.
//
//   per peer                    per commitment
//   incoming shards -> gather -> reconstruction -> block
fn shard_windows(optimistic_views: u64, requested: usize) -> (NonZero<usize>, NonZero<usize>) {
    let minimum = optimistic_views
        .max(1)
        .checked_add(2)
        .and_then(|views| views.checked_mul(2))
        .and_then(|records| usize::try_from(records).ok())
        .and_then(NonZero::new)
        .expect("shard record window must fit in usize");
    let Some(window) = NonZero::new(requested) else {
        return (SHARD_PEER_BUFFER_SIZE, minimum);
    };
    (SHARD_PEER_BUFFER_SIZE.max(window), minimum.max(window))
}

#[test]
fn shard_windows_cover_both_sides_of_gather() {
    // Omitted settings preserve the independent defaults.
    assert_eq!(shard_windows(0, 0), (NZUsize!(64), NZUsize!(6)));
    assert_eq!(shard_windows(12, 0), (NZUsize!(64), NZUsize!(28)));

    // Each capacity keeps its own minimum even when the other grows.
    assert_eq!(shard_windows(12, 48), (NZUsize!(64), NZUsize!(48)));
    assert_eq!(shard_windows(64, 128), (NZUsize!(128), NZUsize!(132)));
    assert_eq!(shard_windows(12, 512), (NZUsize!(512), NZUsize!(512)));
}

// The byte budget covers whole pages, including their checksum records.
fn page_cache(name: &'static str, bytes: usize, page_bytes: u32) -> CacheRef {
    CacheRef::new(
        paged::page_size(page_bytes),
        NonZero::new(bytes / page_bytes as usize)
            .unwrap_or_else(|| panic!("{name} page cache must hold at least one page")),
    )
}

fn block_targets<H, P>(
    block: &EngineBlock<H, P>,
) -> (
    StateSyncTarget<H::Digest>,
    TransactionHistoryTarget<H::Digest>,
)
where
    H: Hasher,
    P: PublicKey,
{
    (
        StateSyncTarget {
            root: block.state_sync.ops_root,
            range: non_empty_range!(
                mmr::Location::new(block.header.state_range.start()),
                mmr::Location::new(block.header.state_range.end())
            ),
        },
        TransactionHistoryTarget {
            root: block.header.transactions_root,
            range: non_empty_range!(
                mmr::Location::new(block.header.transactions_range.end() - 1),
                mmr::Location::new(block.header.transactions_range.end())
            ),
        },
    )
}

async fn init_finalizations_archive<E, H, P, V>(
    context: &E,
    page_cache: &CacheRef,
    partition_prefix: &str,
    items_per_section: NonZero<u64>,
    participants: usize,
) -> PrunableArchive<EightCap, E, H::Digest, EngineFinalization<P, V, H>>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage + Network,
    H: Hasher,
    P: PublicKey,
    V: EpochConfig,
{
    let start = Instant::now();
    let archive = prunable::Archive::init(
        context.child("finalizations_by_height"),
        prunable::Config {
            translator: EightCap,
            metadata_partition: format!("{partition_prefix}-finalizations-by-height-metadata"),
            key_partition: format!("{partition_prefix}-finalizations-by-height-key"),
            key_page_cache: page_cache.clone(),
            value_partition: format!("{partition_prefix}-finalizations-by-height-value"),
            compression: FREEZER_VALUE_COMPRESSION,
            items_per_section,
            codec_config: participants,
            replay_buffer: REPLAY_BUFFER,
            key_write_buffer: WRITE_BUFFER,
            value_write_buffer: WRITE_BUFFER,
        },
    )
    .await
    .expect("failed to initialize finalizations archive");
    info!(elapsed = ?start.elapsed(), "restored finalizations archive");
    archive
}

async fn init_finalized_blocks_archive<E, H, P>(
    context: &E,
    page_cache: &CacheRef,
    partition_prefix: &str,
    block_codec: &BlockCfg,
    items_per_section: NonZero<u64>,
) -> PrunableArchive<EightCap, E, H::Digest, CodingBlock<H, P>>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage + Network,
    H: Hasher,
    P: PublicKey,
{
    let start = Instant::now();
    let archive = prunable::Archive::init(
        context.child("finalized_blocks"),
        prunable::Config {
            translator: EightCap,
            metadata_partition: format!("{partition_prefix}-finalized-blocks-metadata"),
            key_partition: format!("{partition_prefix}-finalized-blocks-key"),
            key_page_cache: page_cache.clone(),
            value_partition: format!("{partition_prefix}-finalized-blocks-value"),
            compression: FREEZER_VALUE_COMPRESSION,
            items_per_section,
            codec_config: block_codec.clone(),
            replay_buffer: REPLAY_BUFFER,
            key_write_buffer: WRITE_BUFFER,
            value_write_buffer: WRITE_BUFFER,
        },
    )
    .await
    .expect("failed to initialize finalized blocks archive");
    info!(elapsed = ?start.elapsed(), "restored finalized blocks archive");
    archive
}

fn state_db_config<T>(
    partition_prefix: &str,
    page_cache: &CacheRef,
    strategy: T,
) -> FixedConfig<EightCap, T>
where
    T: Strategy,
{
    FixedConfig {
        merkle: MerkleConfig {
            partition: format!("{partition_prefix}-state-metadata"),
            resident_height: ResidentHeight::default(),
            replay_buffer: REPLAY_BUFFER,
            strategy,
        },
        log: FixedJournalConfig {
            partition: format!("{partition_prefix}-state-log"),
            items_per_blob: ITEMS_PER_BLOB,
            page_cache: page_cache.clone(),
            write_buffer: DB_WRITE_BUFFER,
            replay_buffer: REPLAY_BUFFER,
        },
        translator: EightCap,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(1),
        grafted_metadata_partition: format!("{partition_prefix}-state-grafted-metadata"),
    }
}

fn transaction_db_config<T>(
    partition_prefix: &str,
    page_cache: &CacheRef,
    strategy: T,
) -> keyless_fixed::CompactConfig<T>
where
    T: Strategy,
{
    keyless_fixed::CompactConfig {
        strategy,
        witness: VariableJournalConfig {
            partition: format!("{partition_prefix}-transactions-witness"),
            items_per_section: WITNESS_ITEMS_PER_SECTION,
            compression: None,
            codec_config: (),
            page_cache: page_cache.clone(),
            write_buffer: DB_WRITE_BUFFER,
            replay_buffer: REPLAY_BUFFER,
        },
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use commonware_codec::{Decode, Encode, EncodeSize};
    use commonware_coding::Config as CodingConfig;
    use commonware_coding_reed_solomon::ReedSolomon;
    use commonware_consensus::{
        simplex::{marshal::coding::types::Shard, types::Context},
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{Digest, Digestible, Signer, blake3};
    use commonware_cryptography_blake3::Blake3;
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::{NZU16, non_empty_range};
    use constantinople_primitives::{
        Block, Header, Sealable,
        epoch::{Identity, PrivateKey},
        proposal::{MAXIMUM_BLOCK_SIZE, MAXIMUM_MESSAGE_SIZE, max_transaction_bytes},
    };
    use futures::FutureExt;
    use rand::{SeedableRng, rngs::StdRng};
    use std::num::NonZeroU64;

    #[test]
    fn engine_block_preserves_inner_wire_encoding() {
        let mut rng = StdRng::from_seed([17u8; 32]);
        let signer = PrivateKey::random(&mut rng);
        let coding_config = CodingConfig {
            minimum_shards: NZU16!(2),
            extra_shards: NZU16!(2),
        };
        let parent = EngineCommitment::<Blake3, Identity>::from((
            blake3::Digest::EMPTY,
            blake3::Digest::EMPTY,
            blake3::Digest::EMPTY,
            coding_config,
        ));
        let header = constantinople_primitives::Header {
            context: Context {
                round: Round::new(Epoch::zero(), View::zero()),
                leader: signer.public_key(),
                parent: (View::zero(), parent),
            },
            parent: blake3::Digest::EMPTY,
            height: 0,
            timestamp: 0,
            state_root: constantinople_primitives::StateSyncProof::initial::<Blake3>()
                .root::<Blake3>(),
            state_range: non_empty_range!(0, 1),
            transactions_root: blake3::Digest::EMPTY,
            next_epoch: None,
            transactions_range: non_empty_range!(0, 1),
        };
        let inner = Block::new(
            header,
            Vec::new(),
            constantinople_primitives::StateSyncProof::initial::<Blake3>(),
        )
        .seal(&mut Blake3::default());
        let encoded = inner.encode();
        let block: EngineBlock<Blake3, Identity> = inner.into();

        assert_eq!(block.encode(), encoded);
        assert_eq!(
            EngineBlock::<Blake3, Identity>::decode_cfg(encoded.clone(), &BlockCfg::default(),)
                .expect("typed block encoding should decode")
                .encode(),
            encoded,
        );
    }

    #[test]
    fn shard_limit_accepts_maximum_proposals() {
        // The shortest payment maximizes the transaction count.
        let signer = constantinople_primitives::Wallet::new([13; 32]);
        let transaction = signer
            .sign_reserved(
                constantinople_primitives::SLOT_COUNT as u64,
                signer.public_key(),
                NonZeroU64::MIN,
            )
            .unwrap();
        let proposal_bytes = max_transaction_bytes(MAXIMUM_BLOCK_SIZE).unwrap();
        let transaction_count = proposal_bytes / transaction.encode_size();
        let header = Header {
            context: Context {
                round: Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
                leader: PrivateKey::from_seed(13).public_key(),
                parent: (
                    View::new(u64::MAX),
                    EngineCommitment::<Blake3, Identity>::default(),
                ),
            },
            parent: blake3::Digest::EMPTY,
            height: u64::MAX,
            timestamp: u64::MAX,
            state_root: constantinople_primitives::StateSyncProof::initial::<Blake3>()
                .root::<Blake3>(),
            state_range: non_empty_range!(u64::MAX - 1, u64::MAX),
            transactions_root: blake3::Digest::EMPTY,
            next_epoch: Some(constantinople_primitives::epoch::Checkpoint {
                epoch: 1,
                participants: 4,
                root: [42; 32].into(),
            }),
            transactions_range: non_empty_range!(u64::MAX - 1, u64::MAX),
        };
        let block: EngineBlock<Blake3, Identity> = Block::new(
            header,
            vec![transaction; transaction_count],
            constantinople_primitives::StateSyncProof::initial::<Blake3>(),
        )
        .seal(&mut Blake3::default())
        .into();
        assert!(block.encode_size() <= MAXIMUM_BLOCK_SIZE);

        // Only the unused header allowance and a partial payment can remain.
        assert!(MAXIMUM_BLOCK_SIZE - block.encode_size() < MAXIMUM_BLOCK_SIZE / 4096);
        type TestShard = Shard<EngineBlock<Blake3, Identity>, ReedSolomon<Blake3>, Blake3>;
        for validators in [4, 7, 50] {
            let coding_config = coding_config_for_participants(validators);
            let shards = usize::from(coding_config.minimum_shards.get());

            // Sequential runs the coding job inline, so the future is already ready.
            let digested = Digested::precomputed(block.clone(), block.digest());
            let coded = EngineCodedBlock::encode(digested, coding_config, &Sequential)
                .now_or_never()
                .expect("sequential encoding completes inline");
            let encoded = coded.shard(0).expect("shard zero should exist").encode();
            assert!(encoded.len() <= MAXIMUM_MESSAGE_SIZE as usize);

            TestShard::decode_cfg(encoded.clone(), &MAXIMUM_BLOCK_SIZE)
                .expect("the derived limit should accept a maximum proposal");
            TestShard::decode_cfg(encoded.clone(), &block.encode_size())
                .expect("the exact block budget should accept its shard");

            // Removing one coding word per original shard must reject the same proposal.
            let smaller_budget = block.encode_size() - 2 * shards;
            assert!(TestShard::decode_cfg(encoded, &smaller_budget).is_err());
        }
    }
}
