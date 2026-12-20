//! YAML-serializable validator configuration.

use ahash::AHashMap;
use commonware_codec::{Copying, Decode, DecodeExt, Encode};
use commonware_cryptography::Signer;
use commonware_deployer::aws::Hosts;
use commonware_formatting::{from_hex, hex};
use commonware_p2p::Address;
use commonware_utils::{NZUsize, Participant, TryCollect, ordered::Map};
use constantinople_auth::{
    PrivateKey as TagSecret, PublicKey as TagPublicKey,
    approval::{Committee, Public as ReportPublic, Secret as ReportSecret},
    local::{Network, Node, NodeKeys},
};
use constantinople_primitives::{
    epoch::{Identity, PrivateKey, Schedule, VoteSeed},
    proposal::{MAXIMUM_BLOCK_SIZE, max_transaction_bytes},
};
use serde::Deserialize;
use std::{
    fmt,
    net::SocketAddr,
    num::{NonZeroU16, NonZeroUsize},
    path::Path,
    sync::Arc,
};

const fn default_mac_key_cache() -> NonZeroUsize {
    NZUsize!(5_000_000)
}

pub(crate) const fn default_rayon_threads() -> usize {
    2
}

pub(crate) const fn default_publisher_rayon_threads() -> NonZeroUsize {
    NZUsize!(2)
}

pub(crate) const fn default_metrics_port() -> u16 {
    9090
}

pub(crate) const fn default_upload_max_in_flight() -> usize {
    64
}

pub(crate) const fn default_upload_budget_bytes() -> u64 {
    3 * 1024 * 1024 * 1024
}

// A proposal fills the whole block the protocol accepts, and the pool holds several blocks of
// candidates so a full block is always available under load.
pub(crate) const fn default_leader_term_length() -> std::num::NonZeroU32 {
    std::num::NonZeroU32::MIN
}

pub(crate) const fn default_leader_optimistic_views() -> u64 {
    16
}

pub(crate) const fn default_ingress_permits() -> usize {
    1
}

pub(crate) const fn default_max_propose_bytes() -> usize {
    MAXIMUM_BLOCK_SIZE
}

pub(crate) const fn default_max_pool_bytes() -> usize {
    256 * 1024 * 1024
}

// Sized so operation-log pages stay cached, or at least in Clock2Q+ ghost
// history, until floor advancement reuses them.
pub(crate) const fn default_state_page_cache_bytes() -> usize {
    6 * 1024 * 1024 * 1024
}

pub(crate) const fn default_history_page_cache_bytes() -> usize {
    2 * 1024 * 1024 * 1024
}

/// Indexer wiring for a secondary validator.
///
/// Primary (voting) validators ignore this section. Secondaries with
/// indexer wiring upload finalized blocks, transactions, consensus
/// certificates, and QMDB operation logs into the shared Store.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct IndexerConfig {
    /// URL of the Store receiving finalized uploads.
    pub store_url: String,
    /// API key used by the writer Store clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Rayon threads reserved for index publication.
    #[serde(default = "default_publisher_rayon_threads")]
    pub publisher_rayon_threads: NonZeroUsize,
    /// Caps concurrent uploads after byte admission.
    #[serde(default = "default_upload_max_in_flight")]
    pub upload_max_in_flight: usize,
    /// Bounds estimated memory held across upload stages.
    #[serde(default = "default_upload_budget_bytes")]
    pub upload_budget_bytes: u64,
}

impl fmt::Debug for IndexerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexerConfig")
            .field("store_url", &self.store_url)
            .field("api_key_configured", &self.api_key.is_some())
            .field("publisher_rayon_threads", &self.publisher_rayon_threads)
            .field("upload_max_in_flight", &self.upload_max_in_flight)
            .field("upload_budget_bytes", &self.upload_budget_bytes)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupModeConfig {
    #[default]
    MarshalSync,
    StateSync,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct ValidatorConfig {
    /// Hex-encoded SLH-DSA private key.
    pub private_key: String,
    /// Whether legacy MAC transactions are enabled throughout the deployment.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mac_enabled: bool,
    /// Number of user channel keys each MAC role keeps in memory.
    #[serde(default = "default_mac_key_cache")]
    pub mac_key_cache: NonZeroUsize,
    /// Whether local MAC transactions are enabled throughout the deployment.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_mac_enabled: bool,
    /// Use the single coded body and gate follower votes on signed MAC reports.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub coded_macs: bool,
    /// Hex-encoded X25519 secret, present only on MAC-enabled primaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_private_key: Option<String>,
    /// Hex-encoded X25519 public keys in the same order as `primary_validators`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary_tag_keys: Vec<String>,
    /// Hex-encoded FN-DSA report signing seed, present only on MAC-enabled primaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_private_key: Option<String>,
    /// Hex-encoded FN-DSA report verification keys in primary order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary_report_keys: Vec<String>,
    /// Hex-encoded roster digest and private node setup, present on local MAC primaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_mac_keys: Option<String>,
    /// Hex-encoded public roots for every voting epoch.
    pub vote_schedule: String,
    /// Hex-encoded private voting seed. Empty on non-voting nodes.
    pub vote_seed: String,
    /// Startup sync mode.
    #[serde(default)]
    pub startup: StartupModeConfig,
    /// p2p listen port.
    pub listen_port: u16,
    /// Hex-encoded SLH-DSA public key of the genesis leader.
    pub genesis_leader: String,
    /// Storage partition prefix for this validator.
    pub partition_prefix: String,
    /// Number of voting validators.
    pub num_validators: u32,
    /// Hex-encoded SLH-DSA public keys of the primary (voting) validators,
    /// in voter order. Each peer uses this order to interpret signer indices.
    pub primary_validators: Vec<String>,
    /// Hex-encoded SLH-DSA public keys of the secondary (non-voting) validators.
    /// Must be identical across every validator config in the deployment.
    pub secondary_validators: Vec<String>,
    /// Logging verbosity.
    pub log_level: String,
    /// Tokio worker threads.
    pub worker_threads: usize,
    /// Rayon threads for parallel verification.
    #[serde(default = "default_rayon_threads")]
    pub rayon_threads: usize,
    /// HTTP service port.
    pub http_port: u16,
    /// Prometheus metrics port.
    #[serde(default = "default_metrics_port")]
    pub metrics_port: u16,
    /// Maximum encoded block bytes, including framing. At most 31 MiB.
    #[serde(default = "default_max_propose_bytes")]
    pub max_propose_bytes: usize,
    /// Views per leader term. One rotates the leader every view.
    #[serde(default = "default_leader_term_length")]
    pub leader_term_length: std::num::NonZeroU32,
    /// Views a stable leader may run ahead of certified ancestry.
    #[serde(default = "default_leader_optimistic_views")]
    pub leader_optimistic_views: u64,
    /// Threads of a pool used only for ingress verification. Zero shares the main pool.
    #[serde(default)]
    pub ingress_rayon_threads: usize,
    /// Ingress batches admitted to verification at once.
    #[serde(default = "default_ingress_permits")]
    pub ingress_permits: usize,
    /// Concurrent local MAC reservations, independent of the journal sync group size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_mac_admission_slots: Option<NonZeroU16>,
    /// Whether the mempool serves proposal requests ahead of other queued messages and between
    /// bounded slices of block-report bookkeeping.
    #[serde(default)]
    pub mempool_propose_priority: bool,
    /// Whether a proposal build ends after a selection round that drops nothing. A build
    /// otherwise asks the mempool once more.
    #[serde(default)]
    pub propose_skip_final_refill: bool,
    /// Maximum mempool size in bytes.
    #[serde(default = "default_max_pool_bytes")]
    pub max_pool_bytes: usize,
    /// Capacity in bytes of the engine's state QMDB page cache.
    #[serde(default = "default_state_page_cache_bytes")]
    pub state_page_cache_bytes: usize,
    /// Capacity in bytes of the engine's history page cache, shared by the
    /// block, finalization, and marshal archives, transaction history, and
    /// the simplex vote journal.
    #[serde(default = "default_history_page_cache_bytes")]
    pub history_page_cache_bytes: usize,
    /// Trace sampling rate (0.0..=1.0); 0.0 disables uploads. Only honored in
    /// deployer mode, where the hosts file names a monitoring instance.
    #[serde(default)]
    pub traces: f64,
    /// Optional indexer wiring. Honored only for secondary (non-voting)
    /// validators when this section is present.
    #[serde(default)]
    pub indexer: Option<IndexerConfig>,
    /// Optional relayer wiring. Honored only for secondary validators.
    #[serde(default)]
    pub relayer: Option<RelayerConfig>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RelayerConfig {
    /// Per-leader relayer endpoints.
    pub leaders: Vec<RelayerLeaderConfig>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RelayerLeaderConfig {
    /// Hex-encoded SLH-DSA public key of the target leader.
    pub public_key: String,
    /// Relayer URL for submitting to this leader.
    pub url: String,
}

#[derive(Debug, Deserialize)]
struct PeerEntry {
    /// Host name (hex-encoded public key).
    name: String,
    /// p2p socket address.
    p2p: String,
    /// HTTP socket address.
    http: String,
}

#[derive(Debug, Deserialize)]
struct PeersFile {
    /// Primary validator peers.
    validators: Vec<PeerEntry>,
    /// Secondary (non-voting) validator peers.
    #[serde(default)]
    secondaries: Vec<PeerEntry>,
}

/// Decoded key material and network info ready for use by the engine.
pub struct DecodedConfig {
    /// This validator's SLH-DSA private key.
    pub signer: PrivateKey,
    /// This validator's SLH-DSA public key.
    pub public_key: Identity,
    /// Whether legacy MAC transactions are enabled.
    pub mac_enabled: bool,
    pub mac_key_cache: NonZeroUsize,
    /// Whether local MAC transactions are enabled.
    pub local_mac_enabled: bool,
    /// X25519 secret of a MAC-enabled primary.
    pub tag_secret: Option<TagSecret>,
    /// Report signing key, present only on MAC-enabled primaries.
    pub report_secret: Option<ReportSecret>,
    /// MAC report verification committee in voter order.
    pub mac_committee: Option<Arc<Committee>>,
    /// Private setup for a local MAC primary.
    pub local_mac: Option<Arc<Node>>,
    /// Ordered voter roots, bound to the local signing seed on primaries.
    pub schedule: Schedule,
    pub is_primary: bool,
    /// Genesis leader public key.
    pub genesis_leader: Identity,
    /// Local p2p bind address.
    pub listen_bind: SocketAddr,
    /// Advertised p2p address other peers dial.
    pub listen_advertise: SocketAddr,
    /// Primary (voting) validators in voter order.
    pub primary_participants: Map<Identity, Address>,
    /// Secondary (non-voting) validators.
    pub secondary_participants: Map<Identity, Address>,
    /// Storage partition prefix for this validator.
    pub partition_prefix: String,
}

pub struct LoadedConfig {
    /// Decoded key material and network info.
    pub decoded: DecodedConfig,
    /// Startup sync mode.
    pub startup: StartupModeConfig,
    /// Logging verbosity.
    pub log_level: String,
    /// Tokio worker threads.
    pub worker_threads: usize,
    /// Rayon threads for parallel verification.
    pub rayon_threads: usize,
    /// HTTP service bind address.
    pub http_listen: SocketAddr,
    /// Prometheus metrics bind address.
    pub metrics_listen: SocketAddr,
    /// Maximum encoded block bytes, including framing. At most 31 MiB.
    pub max_propose_bytes: usize,
    /// Views per leader term. One rotates the leader every view.
    pub leader_term_length: std::num::NonZeroU32,
    /// Views a stable leader may run ahead of certified ancestry.
    pub leader_optimistic_views: u64,
    /// Threads of a pool used only for ingress verification. Zero shares the main pool.
    pub ingress_rayon_threads: usize,
    /// Ingress batches admitted to verification at once.
    pub ingress_permits: usize,
    /// Concurrent local MAC reservations, including in-progress screening.
    pub local_mac_admission_slots: NonZeroU16,
    /// Whether the mempool serves proposal requests ahead of other queued messages.
    pub mempool_propose_priority: bool,
    /// Whether a proposal build ends after a selection round that drops nothing.
    pub propose_skip_final_refill: bool,
    /// Maximum mempool size in bytes.
    pub max_pool_bytes: usize,
    /// Capacity in bytes of the engine's state QMDB page cache.
    pub state_page_cache_bytes: usize,
    /// Capacity in bytes of the engine's history page cache, shared by the
    /// block, finalization, and marshal archives, transaction history, and
    /// the simplex vote journal.
    pub history_page_cache_bytes: usize,
    /// OTLP traces endpoint and sampling rate, when trace uploads are enabled.
    pub otel: Option<(String, f64)>,
    /// Whether logs are emitted as JSON.
    pub json_logs: bool,
    /// Whether this node is managed by the deployer.
    pub deployer_managed: bool,
    /// Optional indexer wiring (secondaries only).
    pub indexer: Option<IndexerConfig>,
    /// Optional relayer wiring (secondaries only).
    pub relayer: Option<RelayerConfig>,
}

fn decode_hex(field_name: &str, hex_str: &str) -> Vec<u8> {
    from_hex(hex_str).unwrap_or_else(|| panic!("bad {field_name} hex"))
}

fn decode_private_key(hex_str: &str) -> PrivateKey {
    let bytes = decode_hex("private_key", hex_str);
    PrivateKey::decode(Copying(&bytes)).expect("failed to decode private key")
}

fn decode_public_key(field_name: &str, hex_str: &str) -> Identity {
    let bytes = decode_hex(field_name, hex_str);
    Identity::decode(Copying(&bytes)).expect("failed to decode public key")
}

fn mac_network(primary: &[Identity], tag_keys: &[TagPublicKey]) -> Network {
    assert_eq!(
        tag_keys.len(),
        primary.len(),
        "primary_tag_keys must list one key per primary validator",
    );
    let roster = primary
        .iter()
        .zip(tag_keys)
        .map(|(identity, tag_key)| {
            (
                identity
                    .as_ref()
                    .try_into()
                    .expect("32-byte validator identity"),
                *tag_key,
            )
        })
        .collect::<Vec<_>>();
    Network::new(&roster)
        .expect("MACs require a 50-primary roster in sorted identity order with unique tag keys")
}

#[derive(Default)]
struct DecodedMac {
    tag_secret: Option<TagSecret>,
    report_secret: Option<ReportSecret>,
    mac_committee: Option<Arc<Committee>>,
    local_mac: Option<Arc<Node>>,
}

fn decode_mac(config: &ValidatorConfig, primary: &[Identity], public_key: &Identity) -> DecodedMac {
    let enabled = config.mac_enabled || config.local_mac_enabled;
    assert!(
        !enabled || config.indexer.is_none(),
        "the indexer requires WOTS+C transaction signatures and does not support MAC batches",
    );
    let ordinal = primary.iter().position(|identity| identity == public_key);
    assert_eq!(
        config.tag_private_key.is_some(),
        enabled && ordinal.is_some(),
        "tag_private_key must be present exactly on MAC-enabled primaries",
    );
    assert_eq!(
        config.report_private_key.is_some(),
        enabled && ordinal.is_some(),
        "report_private_key must be present exactly on MAC-enabled primaries",
    );
    assert_eq!(
        config.local_mac_keys.is_some(),
        config.local_mac_enabled && ordinal.is_some(),
        "local_mac_keys must be present exactly on local MAC primaries",
    );
    if !enabled {
        assert!(
            config.primary_tag_keys.is_empty(),
            "primary_tag_keys requires an enabled MAC mode",
        );
        assert!(
            config.primary_report_keys.is_empty(),
            "primary_report_keys requires an enabled MAC mode",
        );
        return DecodedMac::default();
    }

    let primary_tag_keys = config
        .primary_tag_keys
        .iter()
        .map(|encoded| {
            let bytes = decode_hex("primary_tag_keys", encoded);
            TagPublicKey::decode(Copying(&bytes)).expect("failed to decode tag key")
        })
        .collect::<Vec<_>>();
    let network = mac_network(primary, &primary_tag_keys);
    if let Some(relayer) = &config.relayer {
        let mut leaders = relayer
            .leaders
            .iter()
            .map(|leader| leader.public_key.to_ascii_lowercase())
            .collect::<Vec<_>>();
        leaders.sort_unstable();
        assert!(
            leaders
                .into_iter()
                .eq(primary.iter().map(|key| hex(key.as_ref()))),
            "MAC relayer leaders must list each primary validator exactly once",
        );
    }
    let tag_secret = config.tag_private_key.as_deref().map(|encoded| {
        let bytes = decode_hex("tag_private_key", encoded);
        let secret = TagSecret::decode(Copying(&bytes)).expect("failed to decode tag private key");
        let me = ordinal.expect("tag_private_key requires a primary");
        assert_eq!(
            primary_tag_keys[me],
            secret.public_key(),
            "tag_private_key does not match this validator's entry in primary_tag_keys",
        );
        secret
    });
    assert_eq!(
        config.primary_report_keys.len(),
        primary.len(),
        "primary_report_keys must list one key per primary validator",
    );
    let report_keys = config
        .primary_report_keys
        .iter()
        .map(|encoded| {
            let bytes = decode_hex("primary_report_keys", encoded);
            ReportPublic::decode(Copying(&bytes)).expect("failed to decode report public key")
        })
        .collect::<Vec<_>>();
    let report_secret = config.report_private_key.as_deref().map(|encoded| {
        let bytes = decode_hex("report_private_key", encoded);
        let secret =
            ReportSecret::decode(Copying(&bytes)).expect("failed to decode report private key");
        let me = ordinal.expect("report_private_key requires a primary");
        assert_eq!(
            report_keys[me],
            secret.public_key(),
            "report_private_key does not match this validator's entry in primary_report_keys",
        );
        secret
    });
    let committee = Committee::new(
        network,
        report_keys,
        config.mac_enabled,
        config.local_mac_enabled,
    )
    .expect("invalid MAC report committee");
    let local_mac = config.local_mac_keys.as_deref().map(|encoded| {
        let bytes = decode_hex("local_mac_keys", encoded);
        let (digest, keys) = <([u8; 32], NodeKeys)>::decode(Copying(&bytes))
            .unwrap_or_else(|_| panic!("failed to decode local_mac_keys"));
        assert_eq!(
            &digest,
            network.as_bytes(),
            "local_mac_keys roster digest does not match this deployment",
        );
        let me = ordinal.expect("local_mac_keys requires a primary");
        Arc::new(Node::new(network, Participant::new(me as u32), keys))
    });
    DecodedMac {
        tag_secret,
        report_secret,
        mac_committee: Some(Arc::new(committee)),
        local_mac,
    }
}

fn load_validator_config(path: &Path) -> ValidatorConfig {
    let raw = std::fs::read_to_string(path).expect("failed to read config file");
    let config: ValidatorConfig = serde_yaml::from_str(&raw).unwrap_or_else(|error| {
        if let Some(location) = error.location() {
            panic!(
                "failed to parse config at line {} column {}",
                location.line(),
                location.column(),
            );
        }
        panic!("failed to parse config");
    });
    assert!(
        config.indexer.is_none() || config.startup != StartupModeConfig::StateSync,
        "indexer config cannot use state_sync startup"
    );
    config
}

fn parse_socket(name: &str, socket: &str) -> SocketAddr {
    socket
        .parse()
        .unwrap_or_else(|_| panic!("failed to parse {name} socket"))
}

fn resolve_named_http_url(url: &str, hosts_by_name: &AHashMap<&str, std::net::IpAddr>) -> String {
    let Some(rest) = url.strip_prefix("http://") else {
        return url.to_string();
    };
    let (authority, suffix) = match rest.split_once('/') {
        Some((authority, suffix)) => (authority, format!("/{suffix}")),
        None => (rest, String::new()),
    };
    let Some((host, port)) = authority.rsplit_once(':') else {
        return url.to_string();
    };
    let Some(ip) = hosts_by_name.get(host) else {
        return url.to_string();
    };

    format!("http://{ip}:{port}{suffix}")
}

fn decode_with_network(
    config: ValidatorConfig,
    public_listen: SocketAddr,
    primary_participants: Vec<Identity>,
    secondary_participants: Vec<Identity>,
    resolve: impl Fn(&str) -> SocketAddr,
    otel: Option<(String, f64)>,
    json_logs: bool,
) -> LoadedConfig {
    let signer = decode_private_key(&config.private_key);
    let public_key = signer.public_key();
    let mac = decode_mac(&config, &primary_participants, &public_key);
    // A node can sign only for its own registered voting trees.
    let encoded = decode_hex("vote_schedule", &config.vote_schedule);
    let mut schedule: Schedule = if config.coded_macs {
        assert!(
            mac.mac_committee.is_some(),
            "coded MACs require a report committee"
        );
        Schedule::decode_coded_macs(&encoded, config.num_validators)
    } else {
        Schedule::decode_cfg(Copying(&encoded), &config.num_validators)
    }
    .expect("invalid voting schedule");
    let peers = |names: Vec<Identity>| -> Map<Identity, Address> {
        names
            .into_iter()
            .map(|name| {
                let address = resolve(&hex(&name.encode()));
                (name, Address::Symmetric(address))
            })
            .try_collect()
            .expect("duplicate peer")
    };
    let primary_participants = peers(primary_participants);
    let secondary_participants = peers(secondary_participants);
    assert_eq!(
        schedule.participants(),
        primary_participants.keys(),
        "voting roster does not match primary validators"
    );
    assert!(
        schedule.checkpoints().len() >= 2,
        "missing successor registration"
    );
    let is_primary = primary_participants.get_value(&public_key).is_some();
    assert_eq!(
        is_primary,
        !config.vote_seed.is_empty(),
        "only voting validators need a seed"
    );
    if is_primary {
        let seed = VoteSeed::new(
            decode_hex("vote_seed", &config.vote_seed)
                .try_into()
                .expect("expected 32-byte vote seed"),
        );
        schedule = schedule
            .with_signer(&public_key, &seed)
            .expect("voting seed does not match registered roots");
    }
    assert!(
        config.max_propose_bytes <= MAXIMUM_BLOCK_SIZE,
        "max_propose_bytes {} exceeds encoded block limit {MAXIMUM_BLOCK_SIZE}",
        config.max_propose_bytes,
    );
    assert!(
        max_transaction_bytes(config.max_propose_bytes).is_some(),
        "max_propose_bytes {} is too small for an encoded empty block",
        config.max_propose_bytes,
    );
    if is_primary && config.relayer.is_some() {
        panic!("relayer config is only valid on secondary validators");
    }
    if config.indexer.is_some() && config.relayer.is_some() {
        panic!("relayer and indexer configs cannot be enabled on the same secondary");
    }
    let genesis_leader = decode_public_key("genesis_leader", &config.genesis_leader);
    let listen_bind: SocketAddr = format!("0.0.0.0:{}", config.listen_port)
        .parse()
        .expect("bad listen port");
    let http_listen: SocketAddr = format!("0.0.0.0:{}", config.http_port)
        .parse()
        .expect("bad HTTP listen port");
    let metrics_listen: SocketAddr = format!("0.0.0.0:{}", config.metrics_port)
        .parse()
        .expect("bad metrics listen port");

    LoadedConfig {
        decoded: DecodedConfig {
            signer,
            public_key,
            mac_enabled: config.mac_enabled,
            mac_key_cache: config.mac_key_cache,
            local_mac_enabled: config.local_mac_enabled,
            tag_secret: mac.tag_secret,
            report_secret: mac.report_secret,
            mac_committee: mac.mac_committee,
            local_mac: mac.local_mac,
            schedule,
            is_primary,
            genesis_leader,
            listen_bind,
            listen_advertise: public_listen,
            primary_participants,
            secondary_participants,
            partition_prefix: config.partition_prefix,
        },
        startup: config.startup,
        log_level: config.log_level,
        worker_threads: config.worker_threads,
        rayon_threads: config.rayon_threads,
        http_listen,
        metrics_listen,
        max_propose_bytes: config.max_propose_bytes,
        leader_term_length: config.leader_term_length,
        leader_optimistic_views: config.leader_optimistic_views,
        ingress_rayon_threads: config.ingress_rayon_threads,
        ingress_permits: config.ingress_permits,
        local_mac_admission_slots: config
            .local_mac_admission_slots
            .unwrap_or(constantinople_mempool::webserver::LocalAdmission::DEFAULT_SLOTS),
        mempool_propose_priority: config.mempool_propose_priority,
        propose_skip_final_refill: config.propose_skip_final_refill,
        state_page_cache_bytes: config.state_page_cache_bytes,
        history_page_cache_bytes: config.history_page_cache_bytes,
        max_pool_bytes: config.max_pool_bytes,
        otel,
        json_logs,
        deployer_managed: json_logs,
        indexer: config.indexer,
        relayer: config.relayer,
    }
}

/// Decode the primary/secondary hex lists from the YAML. Panics if `self_key`
/// is absent from both lists, because every node must be explicitly declared.
fn decode_participants(
    primary_hex: &[String],
    secondary_hex: &[String],
    self_key: &Identity,
) -> (Vec<Identity>, Vec<Identity>) {
    let primary = primary_hex
        .iter()
        .map(|hex_str| decode_public_key("primary_validators", hex_str))
        .collect::<Vec<_>>();
    let secondary = secondary_hex
        .iter()
        .map(|hex_str| decode_public_key("secondary_validators", hex_str))
        .collect::<Vec<_>>();
    if !primary.contains(self_key) && !secondary.contains(self_key) {
        let self_hex = hex(&self_key.encode());
        panic!(
            "self public key '{self_hex}' not listed in primary_validators or secondary_validators"
        );
    }
    (primary, secondary)
}

pub fn load_local_config(peers_path: &Path, config_path: &Path) -> LoadedConfig {
    let config = load_validator_config(config_path);
    let signer = decode_private_key(&config.private_key);
    let self_public_key = signer.public_key();
    let self_name = hex(&self_public_key.encode());
    let raw_peers = std::fs::read_to_string(peers_path).expect("failed to read peers file");
    let peers: PeersFile = serde_yaml::from_str(&raw_peers).expect("failed to parse peers file");

    let (primary_participants, secondary_participants) = decode_participants(
        &config.primary_validators,
        &config.secondary_validators,
        &self_public_key,
    );

    // Self lookup must succeed against either the primary or secondary sections.
    let peers_by_name = peers
        .validators
        .into_iter()
        .chain(peers.secondaries)
        .map(|peer| {
            let name = peer.name.clone();
            (name, peer)
        })
        .collect::<AHashMap<_, _>>();

    let self_peer = peers_by_name
        .get(&self_name)
        .unwrap_or_else(|| panic!("missing self peer '{self_name}'"));
    let public_listen = parse_socket("self p2p", &self_peer.p2p);
    let _self_http = parse_socket("self http", &self_peer.http);

    decode_with_network(
        config,
        public_listen,
        primary_participants,
        secondary_participants,
        |name| {
            let peer = peers_by_name
                .get(name)
                .unwrap_or_else(|| panic!("missing validator peer '{name}'"));
            parse_socket("validator p2p", &peer.p2p)
        },
        None,
        false,
    )
}

pub fn load_deployer_config(hosts_path: &Path, config_path: &Path) -> LoadedConfig {
    let mut config = load_validator_config(config_path);
    let signer = decode_private_key(&config.private_key);
    let self_public_key = signer.public_key();
    let self_name = hex(&self_public_key.encode());
    let raw_hosts = std::fs::read_to_string(hosts_path).expect("failed to read hosts file");
    let hosts: Hosts = serde_yaml::from_str(&raw_hosts).expect("failed to parse hosts file");

    let (primary_participants, secondary_participants) = decode_participants(
        &config.primary_validators,
        &config.secondary_validators,
        &self_public_key,
    );

    let hosts_by_name = hosts
        .hosts
        .iter()
        .map(|host| (host.name.as_str(), host.ip))
        .collect::<AHashMap<_, _>>();

    if let Some(indexer) = config.indexer.as_mut() {
        indexer.store_url = resolve_named_http_url(&indexer.store_url, &hosts_by_name);
    }
    if let Some(relayer) = config.relayer.as_mut() {
        for leader in &mut relayer.leaders {
            leader.url = resolve_named_http_url(&leader.url, &hosts_by_name);
        }
    }

    let self_ip = hosts_by_name
        .get(self_name.as_str())
        .unwrap_or_else(|| panic!("missing self host '{self_name}'"));
    let public_listen = SocketAddr::new(*self_ip, config.listen_port);

    let listen_port = config.listen_port;
    let otel = (config.traces > 0.0).then(|| {
        (
            format!("http://{}:4318/v1/traces", hosts.monitoring.private),
            config.traces,
        )
    });

    decode_with_network(
        config,
        public_listen,
        primary_participants,
        secondary_participants,
        |name| {
            let ip = hosts_by_name
                .get(name)
                .unwrap_or_else(|| panic!("missing validator host '{name}'"));
            SocketAddr::new(*ip, listen_port)
        },
        otel,
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        IndexerConfig, StartupModeConfig, ValidatorConfig, default_history_page_cache_bytes,
        default_max_pool_bytes, default_max_propose_bytes, default_state_page_cache_bytes,
        default_upload_budget_bytes, default_upload_max_in_flight, load_deployer_config,
        load_local_config,
    };
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_cryptography::Signer;
    use commonware_formatting::hex;
    use commonware_utils::test_rng;
    use constantinople_auth::{
        PrivateKey as TagSecret,
        approval::Secret as ReportSecret,
        local::{Network, NodeKeys, VALIDATORS as MAC_VALIDATORS},
    };
    use constantinople_primitives::{
        epoch::{Identity, PrivateKey},
        fixtures::{rosters, vote_seed},
    };
    use std::{
        fs,
        net::SocketAddr,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static TEMP_PATH_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn indexer_config_omits_absent_api_key() {
        let config: IndexerConfig =
            serde_yaml::from_str("store_url: http://chain-indexer:8090\nupload_max_in_flight: 8\n")
                .expect("indexer config should parse");
        assert_eq!(config.api_key, None);
        assert_eq!(config.upload_max_in_flight, 8);

        let encoded = serde_yaml::to_string(&config).expect("indexer config should serialize");
        assert!(encoded.contains("upload_max_in_flight: 8"));
        assert!(!encoded.contains("api_key"));
    }

    #[test]
    fn indexer_config_serializes_key_without_debugging_it() {
        let config = IndexerConfig {
            store_url: "https://store.example.com".to_string(),
            api_key: Some("writer-secret".to_string()),
            publisher_rayon_threads: super::default_publisher_rayon_threads(),
            upload_max_in_flight: default_upload_max_in_flight(),
            upload_budget_bytes: default_upload_budget_bytes(),
        };

        let encoded = serde_yaml::to_string(&config).expect("indexer config should serialize");
        assert!(encoded.contains("api_key: writer-secret"));

        let debug = format!("{config:?}");
        assert!(!debug.contains("writer-secret"));
        assert!(debug.contains("api_key_configured: true"));
    }

    fn temp_path(prefix: &str, suffix: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        let counter = TEMP_PATH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let process = std::process::id();
        std::env::temp_dir().join(format!("{prefix}-{process}-{unique}-{counter}{suffix}"))
    }

    /// Primaries and secondaries have disjoint identity seeds.
    struct Cluster {
        primary_signers: Vec<PrivateKey>,
        primary_keys: Vec<Identity>,
        secondary_signers: Vec<PrivateKey>,
        secondary_keys: Vec<Identity>,
        vote_schedule_hex: String,
    }

    impl Cluster {
        fn new(primary_count: u64, secondary_count: u64) -> Self {
            let mut cluster = Self::without_vote_schedule(primary_count, secondary_count);
            cluster.vote_schedule_hex = hex(&rosters(&cluster.primary_keys, 1).encode());
            cluster
        }

        fn without_vote_schedule(primary_count: u64, secondary_count: u64) -> Self {
            let primary_signers = (0..primary_count)
                .map(PrivateKey::from_seed)
                .collect::<Vec<_>>();
            let primary_keys = primary_signers
                .iter()
                .map(Signer::public_key)
                .collect::<Vec<_>>();
            let secondary_signers = (0..secondary_count)
                .map(|i| PrivateKey::from_seed(1_000_000 + i))
                .collect::<Vec<_>>();
            let secondary_keys = secondary_signers
                .iter()
                .map(Signer::public_key)
                .collect::<Vec<_>>();

            Self {
                primary_signers,
                primary_keys,
                secondary_signers,
                secondary_keys,
                vote_schedule_hex: String::new(),
            }
        }

        fn primary_hex_list(&self) -> Vec<String> {
            self.primary_keys
                .iter()
                .map(|pk| hex(&pk.encode()))
                .collect()
        }

        fn secondary_hex_list(&self) -> Vec<String> {
            self.secondary_keys
                .iter()
                .map(|pk| hex(&pk.encode()))
                .collect()
        }

        /// Build a [`ValidatorConfig`] for primary slot `index`.
        fn primary_config(&self, index: usize, startup: StartupModeConfig) -> ValidatorConfig {
            let signer = &self.primary_signers[index];
            let seed = vote_seed(&self.primary_keys[index]);
            ValidatorConfig {
                private_key: hex(&signer.encode()),
                mac_enabled: false,
                mac_key_cache: super::default_mac_key_cache(),
                local_mac_enabled: false,
                coded_macs: false,
                tag_private_key: None,
                primary_tag_keys: Vec::new(),
                report_private_key: None,
                primary_report_keys: Vec::new(),
                local_mac_keys: None,
                vote_schedule: self.vote_schedule_hex.clone(),
                vote_seed: seed.expose(|seed| hex(seed)),
                startup,
                listen_port: 9000,
                genesis_leader: hex(&self.primary_keys[0].encode()),
                partition_prefix: format!("validator-{index}"),
                num_validators: self.primary_keys.len() as u32,
                primary_validators: self.primary_hex_list(),
                secondary_validators: self.secondary_hex_list(),
                log_level: "info".to_string(),
                worker_threads: 2,
                rayon_threads: 2,
                http_port: 8080,
                metrics_port: 9090,
                max_propose_bytes: default_max_propose_bytes(),
                leader_term_length: crate::config::default_leader_term_length(),
                leader_optimistic_views: crate::config::default_leader_optimistic_views(),
                ingress_rayon_threads: 0,
                ingress_permits: crate::config::default_ingress_permits(),
                local_mac_admission_slots: None,
                mempool_propose_priority: false,
                propose_skip_final_refill: false,
                state_page_cache_bytes: default_state_page_cache_bytes(),
                history_page_cache_bytes: default_history_page_cache_bytes(),
                max_pool_bytes: default_max_pool_bytes(),
                traces: 0.0,
                indexer: None,
                relayer: None,
            }
        }

        /// Build a secondary config without a voting seed.
        fn secondary_config(&self, index: usize, startup: StartupModeConfig) -> ValidatorConfig {
            let signer = &self.secondary_signers[index];
            ValidatorConfig {
                private_key: hex(&signer.encode()),
                mac_enabled: false,
                mac_key_cache: super::default_mac_key_cache(),
                local_mac_enabled: false,
                coded_macs: false,
                tag_private_key: None,
                primary_tag_keys: Vec::new(),
                report_private_key: None,
                primary_report_keys: Vec::new(),
                local_mac_keys: None,
                vote_schedule: self.vote_schedule_hex.clone(),
                vote_seed: String::new(),
                startup,
                listen_port: 9000,
                genesis_leader: hex(&self.primary_keys[0].encode()),
                partition_prefix: format!("secondary-{index}"),
                num_validators: self.primary_keys.len() as u32,
                primary_validators: self.primary_hex_list(),
                secondary_validators: self.secondary_hex_list(),
                log_level: "info".to_string(),
                worker_threads: 2,
                rayon_threads: 2,
                http_port: 8080,
                metrics_port: 9090,
                max_propose_bytes: default_max_propose_bytes(),
                leader_term_length: crate::config::default_leader_term_length(),
                leader_optimistic_views: crate::config::default_leader_optimistic_views(),
                ingress_rayon_threads: 0,
                ingress_permits: crate::config::default_ingress_permits(),
                local_mac_admission_slots: None,
                mempool_propose_priority: false,
                propose_skip_final_refill: false,
                state_page_cache_bytes: default_state_page_cache_bytes(),
                history_page_cache_bytes: default_history_page_cache_bytes(),
                max_pool_bytes: default_max_pool_bytes(),
                traces: 0.0,
                indexer: None,
                relayer: None,
            }
        }
    }

    fn decode_proposal_config(cluster: &Cluster, budget: usize) -> super::LoadedConfig {
        let mut config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        config.max_propose_bytes = budget;
        super::decode_with_network(
            config,
            "127.0.0.1:9000".parse().unwrap(),
            cluster.primary_keys.clone(),
            Vec::new(),
            |_| "127.0.0.1:9000".parse().unwrap(),
            None,
            false,
        )
    }

    #[test]
    fn legacy_config_defaults_without_mac_material() {
        let cluster = Cluster::new(4, 0);
        let config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        let yaml = serde_yaml::to_value(&config).unwrap();
        for field in [
            "tag_private_key",
            "primary_tag_keys",
            "report_private_key",
            "primary_report_keys",
            "local_mac_keys",
            "local_mac_admission_slots",
            "mac_enabled",
            "local_mac_enabled",
        ] {
            assert!(yaml.get(field).is_none());
        }
        let mut invalid = yaml.clone();
        invalid["local_mac_admission_slots"] = 0.into();
        assert!(serde_yaml::from_value::<ValidatorConfig>(invalid).is_err());
        let loaded = super::decode_with_network(
            serde_yaml::from_value(yaml).unwrap(),
            "127.0.0.1:9000".parse().unwrap(),
            cluster.primary_keys,
            Vec::new(),
            |_| "127.0.0.1:9000".parse().unwrap(),
            None,
            false,
        );
        assert_eq!(loaded.local_mac_admission_slots.get(), 8);
        let decoded = loaded.decoded;
        assert!(!decoded.mac_enabled && !decoded.local_mac_enabled);
        assert!(decoded.tag_secret.is_none());
        assert!(decoded.report_secret.is_none());
        assert!(decoded.mac_committee.is_none());
        assert!(decoded.local_mac.is_none());
    }

    fn local_mac_bundle(network: Network, keys: &NodeKeys) -> String {
        let mut bytes = network.as_bytes().to_vec();
        bytes.extend_from_slice(&keys.encode());
        hex(&bytes)
    }

    fn assert_mac_decode_error(
        config: &ValidatorConfig,
        primary: &[Identity],
        identity: &Identity,
        expected: &str,
    ) {
        let Err(panic) = std::panic::catch_unwind(|| super::decode_mac(config, primary, identity))
        else {
            panic!("expected MAC config to be rejected");
        };
        let message = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
            .expect("panic should carry a validation message");
        assert!(message.contains(expected), "{message}");
    }

    #[test]
    fn mac_config_binds_secrets_to_the_deployment_and_voter_ordinal() {
        // decode_mac uses the identity roster directly. Generating two WOTS+C
        // trees for each of the 50 primaries would test no part of that path.
        let cluster = Cluster::without_vote_schedule(MAC_VALIDATORS as u64, 1);
        let signer = &cluster.primary_keys[0];
        let mut primary = cluster.primary_keys.clone();
        primary.sort_unstable();
        let me = primary.binary_search(signer).unwrap();
        let other = (me + 1) % MAC_VALIDATORS;
        let mut rng = test_rng();
        let tag_secrets = (0..MAC_VALIDATORS)
            .map(|_| TagSecret::random(&mut rng))
            .collect::<Vec<_>>();
        let tag_keys = tag_secrets
            .iter()
            .map(TagSecret::public_key)
            .collect::<Vec<_>>();
        let report_secrets = (0..MAC_VALIDATORS)
            .map(|index| ReportSecret::decode(Copying(&[index as u8; 32])).unwrap())
            .collect::<Vec<_>>();
        let network = super::mac_network(&primary, &tag_keys);
        let node_keys = NodeKeys::generate(&mut rng);

        let mut config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        config.primary_validators = primary.iter().map(|key| hex(&key.encode())).collect();
        config.primary_tag_keys = tag_keys.iter().map(|key| hex(&key.encode())).collect();
        config.tag_private_key = Some(hex(&tag_secrets[me].encode()));
        config.primary_report_keys = report_secrets
            .iter()
            .map(|secret| hex(&secret.public_key().encode()))
            .collect();
        config.mac_enabled = true;
        assert_mac_decode_error(
            &config,
            &primary,
            signer,
            "report_private_key must be present",
        );
        config.report_private_key = Some(hex(&report_secrets[me].encode()));
        let decoded = super::decode_mac(&config, &primary, signer);
        assert_eq!(decoded.tag_secret.unwrap().public_key(), tag_keys[me]);
        assert_eq!(
            decoded.report_secret.unwrap().public_key(),
            report_secrets[me].public_key(),
        );
        let committee = decoded.mac_committee.unwrap();
        assert_eq!(committee.network(), network);
        assert!(committee.supports(false));
        assert!(!committee.supports(true));
        assert!(decoded.local_mac.is_none());

        config.report_private_key = Some(hex(&report_secrets[other].encode()));
        assert_mac_decode_error(
            &config,
            &primary,
            signer,
            "report_private_key does not match",
        );
        config.report_private_key = Some(hex(&report_secrets[me].encode()));

        let other_report_key = config.primary_report_keys[other].clone();
        config.primary_report_keys[other] = config.primary_report_keys[me].clone();
        assert_mac_decode_error(&config, &primary, signer, "invalid MAC report committee");
        config.primary_report_keys[other] = other_report_key;

        config.local_mac_enabled = true;
        assert_mac_decode_error(&config, &primary, signer, "local_mac_keys must be present");
        config.local_mac_keys = Some(local_mac_bundle(network, &node_keys[me]));
        let decoded = super::decode_mac(&config, &primary, signer);
        let local = decoded.local_mac.unwrap();
        assert!(decoded.mac_committee.unwrap().supports(true));
        assert_eq!(usize::from(local.me()), me);
        assert_eq!(local.network(), network);

        let mut wrong_order = primary.clone();
        wrong_order.swap(0, 1);
        assert_mac_decode_error(&config, &wrong_order, signer, "sorted identity order");

        config.tag_private_key = Some(hex(&tag_secrets[other].encode()));
        assert_mac_decode_error(&config, &primary, signer, "tag_private_key does not match");
        config.tag_private_key = Some(hex(&tag_secrets[me].encode()));

        config.local_mac_keys = Some(local_mac_bundle(network, &node_keys[other]));
        assert_mac_decode_error(&config, &primary, signer, "wrong local MAC key assignment");

        let mut another_roster = tag_keys;
        another_roster[other] = TagSecret::random(&mut rng).public_key();
        let another_network = super::mac_network(&primary, &another_roster);
        let another_node_keys = NodeKeys::generate(&mut rng);
        config.local_mac_keys = Some(local_mac_bundle(another_network, &another_node_keys[me]));
        assert_mac_decode_error(&config, &primary, signer, "roster digest does not match");

        let mut secondary_config = cluster.secondary_config(0, StartupModeConfig::MarshalSync);
        let secondary = &cluster.secondary_keys[0];
        secondary_config.local_mac_enabled = true;
        secondary_config.primary_tag_keys = config.primary_tag_keys.clone();
        secondary_config.primary_report_keys = config.primary_report_keys.clone();
        let leaders = primary
            .iter()
            .rev()
            .map(|identity| super::RelayerLeaderConfig {
                public_key: hex(identity.as_ref()).to_ascii_uppercase(),
                url: "http://validator:8080".to_string(),
            })
            .collect::<Vec<_>>();
        secondary_config.relayer = Some(super::RelayerConfig {
            leaders: leaders.clone(),
        });
        let decoded = super::decode_mac(&secondary_config, &primary, secondary);
        assert!(decoded.tag_secret.is_none() && decoded.local_mac.is_none());
        assert!(decoded.report_secret.is_none());
        let committee = decoded.mac_committee.unwrap();
        assert_eq!(committee.network(), network);
        assert!(!committee.supports(false));
        assert!(committee.supports(true));
        secondary_config.indexer = Some(indexer_config("http://127.0.0.1:8090"));
        assert_mac_decode_error(
            &secondary_config,
            &primary,
            secondary,
            "the indexer requires WOTS+C",
        );
        secondary_config.indexer = None;
        secondary_config.report_private_key = config.report_private_key.clone();
        assert_mac_decode_error(
            &secondary_config,
            &primary,
            secondary,
            "report_private_key must be present",
        );
        secondary_config.report_private_key = None;
        for bad_leaders in [
            leaders[1..].to_vec(),
            {
                let mut duplicate = leaders.clone();
                duplicate[0].public_key = leaders[1].public_key.clone();
                duplicate
            },
            {
                let mut outsider = leaders.clone();
                outsider[0].public_key = hex(secondary.as_ref());
                outsider
            },
        ] {
            secondary_config.relayer = Some(super::RelayerConfig {
                leaders: bad_leaders,
            });
            assert_mac_decode_error(
                &secondary_config,
                &primary,
                secondary,
                "MAC relayer leaders must list each primary validator exactly once",
            );
        }
        secondary_config.relayer = Some(super::RelayerConfig { leaders });

        secondary_config.local_mac_keys = Some(local_mac_bundle(network, &node_keys[me]));
        assert_mac_decode_error(
            &secondary_config,
            &primary,
            secondary,
            "local_mac_keys must be present",
        );
        secondary_config.tag_private_key = Some(hex(&tag_secrets[me].encode()));
        assert_mac_decode_error(
            &secondary_config,
            &primary,
            secondary,
            "tag_private_key must be present",
        );
    }

    #[test]
    fn accepts_maximum_proposal_budget_independent_of_voter_count() {
        for validators in [4, 7] {
            let cluster = Cluster::new(validators, 0);
            let loaded = decode_proposal_config(&cluster, super::MAXIMUM_BLOCK_SIZE);
            assert_eq!(loaded.max_propose_bytes, super::MAXIMUM_BLOCK_SIZE);
        }
    }

    #[test]
    fn rejects_oversized_proposal_budgets_independent_of_voter_count() {
        let maximum = super::MAXIMUM_BLOCK_SIZE;
        for validators in [4, 7] {
            let cluster = Cluster::new(validators, 0);
            for budget in [maximum + 1, usize::MAX] {
                let Err(error) =
                    std::panic::catch_unwind(|| decode_proposal_config(&cluster, budget))
                else {
                    panic!("oversized proposal budget should fail");
                };
                let message = error.downcast_ref::<String>().expect("panic message");
                assert_eq!(
                    message,
                    &format!("max_propose_bytes {budget} exceeds encoded block limit {maximum}"),
                );
            }
        }
    }

    #[test]
    fn validates_minimum_encoded_block_budget() {
        let cluster = Cluster::new(4, 0);
        let minimum = (0..=super::MAXIMUM_BLOCK_SIZE)
            .find(|&budget| super::max_transaction_bytes(budget).is_some())
            .expect("empty block fits within the consensus limit");
        for budget in [0, 1, minimum - 1] {
            let Err(error) = std::panic::catch_unwind(|| decode_proposal_config(&cluster, budget))
            else {
                panic!("budget below empty block size should fail");
            };
            let message = error.downcast_ref::<String>().expect("panic message");
            assert_eq!(
                message,
                &format!("max_propose_bytes {budget} is too small for an encoded empty block"),
            );
        }
        assert_eq!(
            decode_proposal_config(&cluster, minimum).max_propose_bytes,
            minimum
        );
    }

    fn indexer_config(store_url: &str) -> IndexerConfig {
        IndexerConfig {
            store_url: store_url.to_string(),
            api_key: None,
            publisher_rayon_threads: super::default_publisher_rayon_threads(),
            upload_max_in_flight: default_upload_max_in_flight(),
            upload_budget_bytes: default_upload_budget_bytes(),
        }
    }

    #[test]
    fn omitted_cache_budgets_use_independent_defaults() {
        let cluster = Cluster::new(2, 0);
        let config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        let mut value = serde_yaml::to_value(config).unwrap();
        let mapping = value.as_mapping_mut().unwrap();
        mapping.remove("state_page_cache_bytes");
        mapping.remove("history_page_cache_bytes");

        let config: ValidatorConfig = serde_yaml::from_value(value).unwrap();
        assert_eq!(config.state_page_cache_bytes, 6 * 1024 * 1024 * 1024);
        assert_eq!(config.history_page_cache_bytes, 2 * 1024 * 1024 * 1024);
    }

    #[test]
    fn local_config_resolves_validator_peers() {
        let cluster = Cluster::new(2, 0);
        let self_key = &cluster.primary_keys[0];
        let peer_key = &cluster.primary_keys[1];
        let config_path = temp_path("validator-config", ".yaml");
        let peers_path = temp_path("validator-peers", ".yaml");

        let mut config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        config.max_propose_bytes = 1_234_567;
        config.local_mac_admission_slots = Some(commonware_utils::NZU16!(16));
        config.max_pool_bytes = 9_876_543;
        config.state_page_cache_bytes = 64 * 1024 * 1024;
        config.history_page_cache_bytes = 32 * 1024 * 1024;
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &peers_path,
            format!(
                r#"validators:
  - name: "{self_name}"
    p2p: "127.0.0.1:9000"
    http: "127.0.0.1:8080"
  - name: "{peer_name}"
    p2p: "127.0.0.1:9001"
    http: "127.0.0.1:8081"
"#,
                self_name = hex(&self_key.encode()),
                peer_name = hex(&peer_key.encode()),
            ),
        )
        .expect("peers should write");

        let loaded = load_local_config(&peers_path, &config_path);

        assert!(!loaded.json_logs);
        assert!(!loaded.deployer_managed);
        assert_eq!(loaded.startup, StartupModeConfig::MarshalSync);
        assert_eq!(loaded.http_listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(loaded.metrics_listen, "0.0.0.0:9090".parse().unwrap());
        assert_eq!(loaded.max_propose_bytes, 1_234_567);
        assert_eq!(loaded.local_mac_admission_slots.get(), 16);
        assert_eq!(loaded.max_pool_bytes, 9_876_543);
        assert_eq!(loaded.state_page_cache_bytes, 64 * 1024 * 1024);
        assert_eq!(loaded.history_page_cache_bytes, 32 * 1024 * 1024);
        assert_eq!(loaded.decoded.listen_bind, "0.0.0.0:9000".parse().unwrap());
        assert_eq!(
            loaded.decoded.listen_advertise,
            "127.0.0.1:9000".parse::<SocketAddr>().unwrap()
        );
        assert!(loaded.decoded.is_primary);
        assert_eq!(loaded.decoded.primary_participants.len(), 2);
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(self_key)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(peer_key)
                .is_some()
        );
        assert!(loaded.decoded.secondary_participants.is_empty());
        assert_eq!(
            loaded
                .decoded
                .primary_participants
                .get_value(peer_key)
                .unwrap(),
            &commonware_p2p::Address::Symmetric("127.0.0.1:9001".parse().unwrap())
        );

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(peers_path);
    }

    #[test]
    fn deployer_config_resolves_validator_hosts() {
        let cluster = Cluster::new(2, 0);
        let self_key = &cluster.primary_keys[0];
        let peer_key = &cluster.primary_keys[1];
        let self_name = hex(&self_key.encode());
        let peer_name = hex(&peer_key.encode());
        let config_path = temp_path("validator-config", ".yaml");
        let hosts_path = temp_path("validator-hosts", ".yaml");

        let mut config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        config.max_propose_bytes = 1_234_567;
        config.max_pool_bytes = 9_876_543;
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            format!(
                r#"monitoring:
  public: 10.0.0.1
  private: 10.0.0.2
hosts:
  - name: "{self_name}"
    region: us-east-1
    ip: 203.0.113.1
  - name: "{peer_name}"
    region: us-west-2
    ip: 203.0.113.2
"#,
            ),
        )
        .expect("hosts should write");

        let loaded = load_deployer_config(&hosts_path, &config_path);

        assert!(loaded.json_logs);
        assert!(loaded.deployer_managed);
        assert_eq!(loaded.startup, StartupModeConfig::MarshalSync);
        assert_eq!(loaded.http_listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(loaded.metrics_listen, "0.0.0.0:9090".parse().unwrap());
        assert_eq!(loaded.max_propose_bytes, 1_234_567);
        assert_eq!(loaded.max_pool_bytes, 9_876_543);
        assert_eq!(loaded.decoded.listen_bind, "0.0.0.0:9000".parse().unwrap());
        assert_eq!(
            loaded.decoded.listen_advertise,
            "203.0.113.1:9000".parse::<SocketAddr>().unwrap()
        );
        assert!(loaded.decoded.is_primary);
        assert_eq!(loaded.decoded.primary_participants.len(), 2);
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(self_key)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(peer_key)
                .is_some()
        );
        assert!(loaded.decoded.secondary_participants.is_empty());
        assert_eq!(
            loaded
                .decoded
                .primary_participants
                .get_value(peer_key)
                .unwrap(),
            &commonware_p2p::Address::Symmetric("203.0.113.2:9000".parse().unwrap())
        );
        assert!(loaded.otel.is_none());

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(hosts_path);
    }

    #[test]
    fn deployer_config_enables_traces_with_sampling_rate() {
        let cluster = Cluster::new(2, 0);
        let self_key = &cluster.primary_keys[0];
        let peer_key = &cluster.primary_keys[1];
        let self_name = hex(&self_key.encode());
        let peer_name = hex(&peer_key.encode());
        let config_path = temp_path("validator-config", ".yaml");
        let hosts_path = temp_path("validator-hosts", ".yaml");

        let mut config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        config.traces = 0.25;
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            format!(
                r#"monitoring:
  public: 10.0.0.1
  private: 10.0.0.2
hosts:
  - name: "{self_name}"
    region: us-east-1
    ip: 203.0.113.1
  - name: "{peer_name}"
    region: us-west-2
    ip: 203.0.113.2
"#,
            ),
        )
        .expect("hosts should write");

        let loaded = load_deployer_config(&hosts_path, &config_path);
        assert_eq!(
            loaded.otel,
            Some(("http://10.0.0.2:4318/v1/traces".to_string(), 0.25))
        );

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(hosts_path);
    }

    #[test]
    fn deployer_config_tracks_all_voters() {
        let cluster = Cluster::new(3, 0);
        let self_key = &cluster.primary_keys[0];
        let peer_one = &cluster.primary_keys[1];
        let third_key = &cluster.primary_keys[2];
        let self_name = hex(&self_key.encode());
        let peer_one_name = hex(&peer_one.encode());
        let third_name = hex(&third_key.encode());
        let config_path = temp_path("validator-config", ".yaml");
        let hosts_path = temp_path("validator-hosts", ".yaml");

        let config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            format!(
                r#"monitoring:
  public: 10.0.0.1
  private: 10.0.0.2
hosts:
  - name: "{self_name}"
    region: us-east-1
    ip: 203.0.113.1
  - name: "{peer_one_name}"
    region: us-west-2
    ip: 203.0.113.2
  - name: "{third_name}"
    region: eu-west-1
    ip: 203.0.113.3
"#,
            ),
        )
        .expect("hosts should write");

        let loaded = load_deployer_config(&hosts_path, &config_path);

        assert_eq!(loaded.decoded.primary_participants.len(), 3);
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(self_key)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(peer_one)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(third_key)
                .is_some()
        );
        assert_eq!(loaded.decoded.primary_participants.len(), 3);

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(hosts_path);
    }

    #[test]
    fn deployer_config_ignores_non_validator_hosts() {
        let cluster = Cluster::new(2, 0);
        let self_key = &cluster.primary_keys[0];
        let peer_key = &cluster.primary_keys[1];
        let self_name = hex(&self_key.encode());
        let peer_name = hex(&peer_key.encode());
        let config_path = temp_path("validator-config", ".yaml");
        let hosts_path = temp_path("validator-hosts", ".yaml");

        let config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            format!(
                r#"monitoring:
  public: 10.0.0.1
  private: 10.0.0.2
hosts:
  - name: "{self_name}"
    region: us-east-1
    ip: 203.0.113.1
  - name: "{peer_name}"
    region: us-west-2
    ip: 203.0.113.2
  - name: "spammer"
    region: us-east-1
    ip: 203.0.113.9
"#,
            ),
        )
        .expect("hosts should write");

        let loaded = load_deployer_config(&hosts_path, &config_path);

        assert_eq!(loaded.decoded.primary_participants.len(), 2);
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(self_key)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(peer_key)
                .is_some()
        );
        assert!(loaded.decoded.secondary_participants.is_empty());

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(hosts_path);
    }

    #[test]
    fn local_config_honors_state_sync_startup() {
        let cluster = Cluster::new(2, 0);
        let self_key = &cluster.primary_keys[0];
        let peer_key = &cluster.primary_keys[1];
        let config_path = temp_path("validator-config", ".yaml");
        let peers_path = temp_path("validator-peers", ".yaml");

        let config = cluster.primary_config(0, StartupModeConfig::StateSync);
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &peers_path,
            format!(
                r#"validators:
  - name: "{self_name}"
    p2p: "127.0.0.1:9000"
    http: "127.0.0.1:8080"
  - name: "{peer_name}"
    p2p: "127.0.0.1:9001"
    http: "127.0.0.1:8081"
"#,
                self_name = hex(&self_key.encode()),
                peer_name = hex(&peer_key.encode()),
            ),
        )
        .expect("peers should write");

        let loaded = load_local_config(&peers_path, &config_path);

        assert_eq!(loaded.startup, StartupModeConfig::StateSync);

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(peers_path);
    }

    #[test]
    #[should_panic(expected = "indexer config cannot use state_sync startup")]
    fn indexer_config_rejects_state_sync() {
        let cluster = Cluster::new(2, 1);
        let config_path = temp_path("validator-config", ".yaml");
        let peers_path = temp_path("missing-validator-peers", ".yaml");
        let mut config = cluster.secondary_config(0, StartupModeConfig::StateSync);
        config.indexer = Some(indexer_config("http://127.0.0.1:8090"));
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");

        load_local_config(&peers_path, &config_path);
    }

    #[test]
    fn deployer_config_resolves_named_store_url() {
        let cluster = Cluster::new(2, 1);
        let self_key = &cluster.secondary_keys[0];
        let primary0_key = &cluster.primary_keys[0];
        let primary1_key = &cluster.primary_keys[1];
        let self_name = hex(&self_key.encode());
        let primary0_name = hex(&primary0_key.encode());
        let primary1_name = hex(&primary1_key.encode());
        let config_path = temp_path("validator-config", ".yaml");
        let hosts_path = temp_path("validator-hosts", ".yaml");

        let mut config = cluster.secondary_config(0, StartupModeConfig::MarshalSync);
        config.indexer = Some(IndexerConfig {
            api_key: Some("writer-key".to_string()),
            ..indexer_config("http://chain-indexer:8090")
        });
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            format!(
                r#"monitoring:
  public: 10.0.0.1
  private: 10.0.0.2
hosts:
  - name: "{primary0_name}"
    region: us-east-1
    ip: 203.0.113.1
  - name: "{primary1_name}"
    region: us-west-2
    ip: 203.0.113.2
  - name: "{self_name}"
    region: eu-west-1
    ip: 203.0.113.3
  - name: "chain-indexer"
    region: us-east-1
    ip: 203.0.113.9
"#,
            ),
        )
        .expect("hosts should write");

        let loaded = load_deployer_config(&hosts_path, &config_path);

        let indexer = loaded
            .indexer
            .expect("secondary should keep indexer config");
        assert_eq!(indexer.store_url, "http://203.0.113.9:8090");
        assert_eq!(indexer.api_key.as_deref(), Some("writer-key"));

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(hosts_path);
    }

    /// A secondary has no private voting seed.
    #[test]
    fn deployer_config_secondary_has_no_voting_seed() {
        let cluster = Cluster::new(2, 1);
        let self_key = &cluster.secondary_keys[0];
        let primary0_key = &cluster.primary_keys[0];
        let primary1_key = &cluster.primary_keys[1];
        let self_name = hex(&self_key.encode());
        let primary0_name = hex(&primary0_key.encode());
        let primary1_name = hex(&primary1_key.encode());
        let config_path = temp_path("validator-config", ".yaml");
        let hosts_path = temp_path("validator-hosts", ".yaml");

        let config = cluster.secondary_config(0, StartupModeConfig::MarshalSync);
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            format!(
                r#"monitoring:
  public: 10.0.0.1
  private: 10.0.0.2
hosts:
  - name: "{primary0_name}"
    region: us-east-1
    ip: 203.0.113.1
  - name: "{primary1_name}"
    region: us-west-2
    ip: 203.0.113.2
  - name: "{self_name}"
    region: eu-west-1
    ip: 203.0.113.3
"#,
            ),
        )
        .expect("hosts should write");

        let loaded = load_deployer_config(&hosts_path, &config_path);

        assert!(!loaded.decoded.is_primary);
        // Primary set has the 2 primaries, secondary set has the one secondary.
        assert_eq!(loaded.decoded.primary_participants.len(), 2);
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(primary0_key)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(primary1_key)
                .is_some()
        );
        assert_eq!(loaded.decoded.secondary_participants.len(), 1);
        assert!(
            loaded
                .decoded
                .secondary_participants
                .get_value(self_key)
                .is_some()
        );
        // Self IP resolved from hosts file via the secondary's hex name.
        assert_eq!(
            loaded.decoded.listen_advertise,
            "203.0.113.3:9000".parse::<SocketAddr>().unwrap()
        );

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(hosts_path);
    }

    /// Explicit YAML lists populate both `primary_participants` and
    /// `secondary_participants` correctly, regardless of host ordering.
    #[test]
    fn deployer_config_populates_primary_and_secondary_lists() {
        let cluster = Cluster::new(2, 2);
        let primary0_key = &cluster.primary_keys[0];
        let primary1_key = &cluster.primary_keys[1];
        let secondary0_key = &cluster.secondary_keys[0];
        let secondary1_key = &cluster.secondary_keys[1];
        let primary0_name = hex(&primary0_key.encode());
        let primary1_name = hex(&primary1_key.encode());
        let secondary0_name = hex(&secondary0_key.encode());
        let secondary1_name = hex(&secondary1_key.encode());
        let config_path = temp_path("validator-config", ".yaml");
        let hosts_path = temp_path("validator-hosts", ".yaml");

        // Load from the perspective of primary[0].
        let config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            format!(
                r#"monitoring:
  public: 10.0.0.1
  private: 10.0.0.2
hosts:
  - name: "{primary0_name}"
    region: us-east-1
    ip: 203.0.113.1
  - name: "{primary1_name}"
    region: us-west-2
    ip: 203.0.113.2
  - name: "{secondary0_name}"
    region: eu-west-1
    ip: 203.0.113.3
  - name: "{secondary1_name}"
    region: ap-south-1
    ip: 203.0.113.4
"#,
            ),
        )
        .expect("hosts should write");

        let loaded = load_deployer_config(&hosts_path, &config_path);

        assert_eq!(loaded.decoded.primary_participants.len(), 2);
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(primary0_key)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(primary1_key)
                .is_some()
        );
        assert_eq!(loaded.decoded.secondary_participants.len(), 2);
        assert!(
            loaded
                .decoded
                .secondary_participants
                .get_value(secondary0_key)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .secondary_participants
                .get_value(secondary1_key)
                .is_some()
        );
        assert!(loaded.decoded.is_primary);
    }

    /// Non-validator hosts (spammer, monitoring) and unlisted hex-named hosts
    /// must not leak into `primary_participants` or `secondary_participants`.
    /// The explicit YAML lists are the only source of truth.
    #[test]
    fn deployer_config_only_explicit_yaml_lists_determine_participants() {
        // Primary cluster: the full consensus set.
        let cluster = Cluster::new(2, 1);
        let primary0_key = &cluster.primary_keys[0];
        let primary1_key = &cluster.primary_keys[1];
        let secondary0_key = &cluster.secondary_keys[0];
        // An extra SLH-DSA host present in hosts.yaml but listed in neither
        // primary_validators nor secondary_validators must be ignored.
        let stranger = PrivateKey::from_seed(9_999_999).public_key();

        let primary0_name = hex(&primary0_key.encode());
        let primary1_name = hex(&primary1_key.encode());
        let secondary0_name = hex(&secondary0_key.encode());
        let stranger_name = hex(&stranger.encode());
        let config_path = temp_path("validator-config", ".yaml");
        let hosts_path = temp_path("validator-hosts", ".yaml");

        let config = cluster.primary_config(0, StartupModeConfig::MarshalSync);
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            format!(
                r#"monitoring:
  public: 10.0.0.1
  private: 10.0.0.2
hosts:
  - name: "{primary0_name}"
    region: us-east-1
    ip: 203.0.113.1
  - name: "{primary1_name}"
    region: us-west-2
    ip: 203.0.113.2
  - name: "{secondary0_name}"
    region: eu-west-1
    ip: 203.0.113.3
  - name: "spammer"
    region: us-east-1
    ip: 203.0.113.8
  - name: "{stranger_name}"
    region: eu-central-1
    ip: 203.0.113.9
"#,
            ),
        )
        .expect("hosts should write");

        let loaded = load_deployer_config(&hosts_path, &config_path);

        // Exactly the explicit YAML list entries, nothing else.
        assert_eq!(loaded.decoded.primary_participants.len(), 2);
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(primary0_key)
                .is_some()
        );
        assert!(
            loaded
                .decoded
                .primary_participants
                .get_value(primary1_key)
                .is_some()
        );
        assert_eq!(loaded.decoded.secondary_participants.len(), 1);
        assert!(
            loaded
                .decoded
                .secondary_participants
                .get_value(secondary0_key)
                .is_some()
        );
        // The stranger (valid SLH-DSA hex name, unlisted) must not appear.
        assert!(
            !loaded
                .decoded
                .primary_participants
                .get_value(&stranger)
                .is_some()
        );
        assert!(
            !loaded
                .decoded
                .secondary_participants
                .get_value(&stranger)
                .is_some()
        );

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(hosts_path);
    }

    /// Local (peers.yaml) path: a secondary node resolves its own p2p address
    /// from the `secondaries:` block of the peers file.
    #[test]
    fn local_config_secondary_resolves_from_secondaries_block() {
        let cluster = Cluster::new(2, 1);
        let self_key = &cluster.secondary_keys[0];
        let primary0_key = &cluster.primary_keys[0];
        let primary1_key = &cluster.primary_keys[1];
        let config_path = temp_path("validator-config", ".yaml");
        let peers_path = temp_path("validator-peers", ".yaml");

        let mut config = cluster.secondary_config(0, StartupModeConfig::MarshalSync);
        config.indexer = Some(indexer_config("http://127.0.0.1:8090"));
        fs::write(
            &config_path,
            serde_yaml::to_string(&config).expect("config should serialize"),
        )
        .expect("config should write");
        fs::write(
            &peers_path,
            format!(
                r#"validators:
  - name: "{primary0_name}"
    p2p: "127.0.0.1:9000"
    http: "127.0.0.1:8080"
  - name: "{primary1_name}"
    p2p: "127.0.0.1:9001"
    http: "127.0.0.1:8081"
secondaries:
  - name: "{self_name}"
    p2p: "127.0.0.1:9100"
    http: "127.0.0.1:8180"
"#,
                primary0_name = hex(&primary0_key.encode()),
                primary1_name = hex(&primary1_key.encode()),
                self_name = hex(&self_key.encode()),
            ),
        )
        .expect("peers should write");

        let loaded = load_local_config(&peers_path, &config_path);

        assert!(!loaded.decoded.is_primary);
        assert_eq!(loaded.decoded.primary_participants.len(), 2);
        assert_eq!(loaded.decoded.secondary_participants.len(), 1);
        assert!(
            loaded
                .decoded
                .secondary_participants
                .get_value(self_key)
                .is_some()
        );
        assert!(loaded.indexer.is_some());
        assert_eq!(
            loaded.decoded.listen_advertise,
            "127.0.0.1:9100".parse::<SocketAddr>().unwrap()
        );

        let _ = fs::remove_file(config_path);
        let _ = fs::remove_file(peers_path);
    }
}
