use super::Profile;
use ahash::AHashMap;
use clap::Args;
use commonware_deployer::aws::Hosts;
use serde::Deserialize;
use std::{
    fs, io,
    net::IpAddr,
    num::ParseIntError,
    path::{Path, PathBuf},
};
use thiserror::Error;

const STORE_URL_ENV: &str = "CONSTANTINOPLE_STORE_URL";
const PORT_ENV: &str = "CONSTANTINOPLE_PORT";

#[derive(Args, Debug)]
pub(super) struct AdapterArgs {
    /// URL of the exoware Store to read from.
    #[arg(long)]
    store_url: Option<String>,
    /// Fetch each page with one transaction multiproof and one body query.
    #[arg(long)]
    batch_page_reads: bool,
    /// Base URL of the relayer accepting transaction submissions.
    #[arg(long)]
    relayer_url: Option<String>,
    /// Bind address.
    #[arg(long, default_value = "0.0.0.0")]
    host: IpAddr,
    /// Listen port.
    #[arg(long)]
    port: Option<u16>,
    /// Serve metrics on a separate port.
    #[arg(long)]
    metrics_port: Option<u16>,
    /// Path to the deployer-generated hosts file.
    #[arg(long, requires = "config")]
    hosts: Option<PathBuf>,
    /// Path to the deployer-provided adapter config YAML.
    #[arg(long, requires = "hosts")]
    config: Option<PathBuf>,
}

#[derive(Deserialize)]
struct DeployerConfig {
    port: u16,
    #[serde(default)]
    metrics_port: Option<u16>,
    store_url: String,
    #[serde(default)]
    batch_page_reads: bool,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    relayer_url: Option<String>,
}

pub(super) struct Settings {
    pub(super) store_url: String,
    pub(super) batch_page_reads: bool,
    pub(super) host: IpAddr,
    pub(super) port: u16,
    pub(super) metrics_port: Option<u16>,
    pub(super) api_key: Option<String>,
    pub(super) relayer_url: Option<String>,
}

#[derive(Debug, Default)]
pub(super) struct Environment {
    store_url: Option<String>,
    port: Option<String>,
}

impl Environment {
    pub(super) fn read() -> Self {
        Self {
            store_url: std::env::var(STORE_URL_ENV).ok(),
            port: std::env::var(PORT_ENV).ok(),
        }
    }
}

#[derive(Debug, Error)]
pub(super) enum SettingsError {
    #[error("deployer mode requires both --hosts and --config")]
    IncompleteDeployerMode,
    #[error("failed to read {adapter} config at {path}")]
    ReadConfig {
        adapter: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to parse {adapter} config at {path}")]
    ParseConfig {
        adapter: &'static str,
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
    #[error("failed to read deployer hosts at {path}")]
    ReadHosts {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to parse deployer hosts at {path}")]
    ParseHosts {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
    #[error(
        "missing Store URL. Provide --store-url, a --hosts and --config pair, or {STORE_URL_ENV}"
    )]
    MissingStoreUrl,
    #[error("{PORT_ENV} must be a valid u16 but was {value:?}")]
    InvalidEnvironmentPort {
        value: String,
        #[source]
        source: ParseIntError,
    },
}

fn load_deployer_config(profile: Profile, path: &Path) -> Result<DeployerConfig, SettingsError> {
    let raw = fs::read_to_string(path).map_err(|source| SettingsError::ReadConfig {
        adapter: profile.name,
        path: path.to_path_buf(),
        source,
    })?;
    serde_yaml::from_str(&raw).map_err(|source| SettingsError::ParseConfig {
        adapter: profile.name,
        path: path.to_path_buf(),
        source,
    })
}

fn resolve_named_http_url(url: &str, hosts_by_name: &AHashMap<String, IpAddr>) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else {
        return url.to_string();
    };
    if parsed.scheme() != "http" {
        return url.to_string();
    }
    let Some(ip) = parsed.host_str().and_then(|host| hosts_by_name.get(host)) else {
        return url.to_string();
    };
    parsed.set_ip_host(*ip).expect("HTTP URLs have a host");
    parsed.into()
}

fn load_deployer_hosts(hosts_path: &Path) -> Result<AHashMap<String, IpAddr>, SettingsError> {
    let raw_hosts = fs::read_to_string(hosts_path).map_err(|source| SettingsError::ReadHosts {
        path: hosts_path.to_path_buf(),
        source,
    })?;
    let hosts: Hosts =
        serde_yaml::from_str(&raw_hosts).map_err(|source| SettingsError::ParseHosts {
            path: hosts_path.to_path_buf(),
            source,
        })?;
    Ok(hosts
        .hosts
        .into_iter()
        .map(|host| (host.name, host.ip))
        .collect())
}

pub(super) fn load_settings(
    profile: Profile,
    args: AdapterArgs,
    environment: Environment,
) -> Result<Settings, SettingsError> {
    let (mut deployer, hosts_by_name) = match (&args.hosts, &args.config) {
        (Some(hosts), Some(config)) => (
            Some(load_deployer_config(profile, config)?),
            load_deployer_hosts(hosts)?,
        ),
        (None, None) => (None, AHashMap::new()),
        _ => return Err(SettingsError::IncompleteDeployerMode),
    };

    // The credential and page read policy belong to the configured Store.
    let batch_page_reads = args.batch_page_reads
        || (args.store_url.is_none() && deployer.as_ref().is_some_and(|cfg| cfg.batch_page_reads));
    let api_key = deployer
        .as_mut()
        .filter(|_| args.store_url.is_none())
        .and_then(|settings| settings.api_key.take());
    let metrics_port = args
        .metrics_port
        .or_else(|| deployer.as_ref().and_then(|settings| settings.metrics_port));
    let relayer_url = args.relayer_url.or_else(|| {
        deployer
            .as_ref()
            .and_then(|settings| settings.relayer_url.clone())
    });
    let store_url = args
        .store_url
        .or_else(|| deployer.as_ref().map(|settings| settings.store_url.clone()))
        .or(environment.store_url)
        .ok_or(SettingsError::MissingStoreUrl)?;
    let port = match args
        .port
        .or_else(|| deployer.as_ref().map(|settings| settings.port))
    {
        Some(port) => port,
        None => match environment.port {
            Some(value) => value
                .parse()
                .map_err(|source| SettingsError::InvalidEnvironmentPort { value, source })?,
            None => profile.default_port,
        },
    };

    Ok(Settings {
        store_url: resolve_named_http_url(&store_url, &hosts_by_name),
        batch_page_reads,
        host: args.host,
        port,
        metrics_port,
        api_key,
        relayer_url: relayer_url.map(|url| resolve_named_http_url(&url, &hosts_by_name)),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        AdapterArgs, Environment, Profile, STORE_URL_ENV, SettingsError, load_settings,
        resolve_named_http_url,
    };
    use crate::adapter::{Cli, command};
    use ahash::AHashMap;
    use clap::FromArgMatches;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    const PROFILES: [Profile; 1] = [Profile {
        name: "explorer-indexer",
        about: "Verified explorer API and transaction submission",
        default_port: 8092,
    }];

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    fn parse(profile: Profile, args: &[String]) -> AdapterArgs {
        let matches = command(profile)
            .try_get_matches_from(
                std::iter::once(profile.name.to_string()).chain(args.iter().cloned()),
            )
            .expect("adapter arguments should parse");
        Cli::from_arg_matches(&matches)
            .expect("adapter arguments should deserialize")
            .adapter
    }

    fn temp_path(prefix: &str, suffix: &str) -> PathBuf {
        let unique = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("{prefix}-{}-{unique}{suffix}", std::process::id()))
    }

    fn deployer_files(profile: Profile, api_key: Option<&str>) -> (PathBuf, PathBuf) {
        let config_path = temp_path(profile.name, ".yaml");
        let hosts_path = temp_path(&format!("{}-hosts", profile.name), ".yaml");
        let key = api_key
            .map(|key| format!("api_key: {key}\n"))
            .unwrap_or_default();
        fs::write(
            &config_path,
            format!(
                "port: {}\nmetrics_port: 9090\nstore_url: http://chain-indexer:8090\nbatch_page_reads: true\nrelayer_url: http://relayer:8080/base\n{key}",
                profile.default_port + 10_000
            ),
        )
        .expect("config should write");
        fs::write(
            &hosts_path,
            "monitoring:\n  public: 10.0.0.1\n  private: 10.0.0.2\nhosts:\n  - name: \"chain-indexer\"\n    region: us-east-1\n    ip: 203.0.113.9\n  - name: \"relayer\"\n    region: us-east-1\n    ip: 203.0.113.10\n",
        )
        .expect("hosts should write");
        (config_path, hosts_path)
    }

    #[test]
    fn environment_only_settings_use_each_profile() {
        for profile in PROFILES {
            let args = parse(profile, &[]);
            let settings = load_settings(
                profile,
                args,
                Environment {
                    store_url: Some("http://environment:8090".to_string()),
                    port: Some((profile.default_port + 10_000).to_string()),
                },
            )
            .expect("environment settings should load");

            assert_eq!(settings.store_url, "http://environment:8090");
            assert_eq!(settings.port, profile.default_port + 10_000);
            assert!(settings.api_key.is_none());
            assert!(settings.relayer_url.is_none());
        }
    }

    #[test]
    fn default_ports_apply_after_environment() {
        for profile in PROFILES {
            let args = parse(profile, &[]);
            let settings = load_settings(
                profile,
                args,
                Environment {
                    store_url: Some("http://environment:8090".to_string()),
                    port: None,
                },
            )
            .expect("environment settings should load");

            assert_eq!(settings.port, profile.default_port);
        }
    }

    #[test]
    fn rejects_missing_and_invalid_environment_settings() {
        for profile in PROFILES {
            let args = parse(profile, &[]);
            let error = load_settings(profile, args, Environment::default())
                .err()
                .expect("missing Store URL should fail");
            assert!(matches!(error, SettingsError::MissingStoreUrl));
            assert!(error.to_string().contains(STORE_URL_ENV));

            let args = parse(profile, &[]);
            let error = load_settings(
                profile,
                args,
                Environment {
                    store_url: Some("http://environment:8090".to_string()),
                    port: Some("invalid".to_string()),
                },
            )
            .err()
            .expect("invalid environment port should fail");
            assert!(matches!(
                error,
                SettingsError::InvalidEnvironmentPort { .. }
            ));
        }
    }

    #[test]
    fn explicit_values_beat_deployer_and_environment() {
        for profile in PROFILES {
            let (config_path, hosts_path) = deployer_files(profile, Some("yaml-read-key"));
            let args = parse(
                profile,
                &[
                    "--store-url".to_string(),
                    "http://cli:8090".to_string(),
                    "--relayer-url".to_string(),
                    "https://cli-relayer/base".to_string(),
                    "--port".to_string(),
                    (profile.default_port + 11_000).to_string(),
                    "--metrics-port".to_string(),
                    "9099".to_string(),
                    "--hosts".to_string(),
                    hosts_path.to_string_lossy().into_owned(),
                    "--config".to_string(),
                    config_path.to_string_lossy().into_owned(),
                ],
            );
            let settings = load_settings(
                profile,
                args,
                Environment {
                    store_url: Some("http://environment:8090".to_string()),
                    port: Some("invalid".to_string()),
                },
            )
            .expect("settings should load");

            assert_eq!(settings.store_url, "http://cli:8090");
            assert!(!settings.batch_page_reads);
            assert_eq!(settings.port, profile.default_port + 11_000);
            assert_eq!(settings.metrics_port, Some(9099));
            assert!(settings.api_key.is_none());
            assert_eq!(
                settings.relayer_url.as_deref(),
                Some("https://cli-relayer/base")
            );

            let _ = fs::remove_file(config_path);
            let _ = fs::remove_file(hosts_path);
        }
    }

    #[test]
    fn deployer_values_beat_environment_and_resolve_hosts() {
        for profile in PROFILES {
            let (config_path, hosts_path) = deployer_files(profile, Some("yaml-read-key"));
            let args = parse(
                profile,
                &[
                    "--hosts".to_string(),
                    hosts_path.to_string_lossy().into_owned(),
                    "--config".to_string(),
                    config_path.to_string_lossy().into_owned(),
                ],
            );
            let settings = load_settings(
                profile,
                args,
                Environment {
                    store_url: Some("http://environment:8090".to_string()),
                    port: Some("invalid".to_string()),
                },
            )
            .expect("settings should load");

            assert_eq!(settings.store_url, "http://203.0.113.9:8090/");
            assert!(settings.batch_page_reads);
            assert_eq!(
                settings.relayer_url.as_deref(),
                Some("http://203.0.113.10:8080/base")
            );
            assert_eq!(settings.metrics_port, Some(9090));
            assert_eq!(settings.port, profile.default_port + 10_000);
            assert_eq!(settings.api_key.as_deref(), Some("yaml-read-key"));

            let _ = fs::remove_file(config_path);
            let _ = fs::remove_file(hosts_path);
        }
    }

    #[test]
    fn service_overrides_keep_credentials_bound_to_store() {
        let profile = PROFILES[0];
        let (config_path, hosts_path) = deployer_files(profile, Some("yaml-read-key"));
        for (flag, url, expected_key, expected_store, expected_relayer) in [
            (
                "--relayer-url",
                "https://other-relayer",
                Some("yaml-read-key"),
                "http://203.0.113.9:8090/",
                "https://other-relayer",
            ),
            (
                "--store-url",
                "http://other-store:8090",
                None,
                "http://other-store:8090",
                "http://203.0.113.10:8080/base",
            ),
            (
                "--relayer-url",
                "http://relayer:8080/api",
                Some("yaml-read-key"),
                "http://203.0.113.9:8090/",
                "http://203.0.113.10:8080/api",
            ),
            (
                "--store-url",
                "http://chain-indexer:9999/data",
                None,
                "http://203.0.113.9:9999/data",
                "http://203.0.113.10:8080/base",
            ),
        ] {
            let args = parse(
                profile,
                &[
                    flag.to_string(),
                    url.to_string(),
                    "--hosts".to_string(),
                    hosts_path.to_string_lossy().into_owned(),
                    "--config".to_string(),
                    config_path.to_string_lossy().into_owned(),
                ],
            );
            let settings = load_settings(profile, args, Environment::default()).expect("settings");
            assert_eq!(settings.api_key.as_deref(), expected_key);
            assert_eq!(settings.store_url, expected_store);
            assert_eq!(settings.relayer_url.as_deref(), Some(expected_relayer));
        }
        fs::remove_file(config_path).expect("remove config");
        fs::remove_file(hosts_path).expect("remove hosts");
    }

    #[test]
    fn deployer_config_can_omit_relayer() {
        let profile = PROFILES[0];
        let (config_path, hosts_path) = deployer_files(profile, None);
        fs::write(
            &config_path,
            "port: 8092\nstore_url: http://chain-indexer:8090\n",
        )
        .expect("config without relayer");
        let args = parse(
            profile,
            &[
                "--hosts".to_string(),
                hosts_path.to_string_lossy().into_owned(),
                "--config".to_string(),
                config_path.to_string_lossy().into_owned(),
            ],
        );
        let settings = load_settings(profile, args, Environment::default()).expect("settings");
        assert!(settings.relayer_url.is_none());
        fs::remove_file(config_path).expect("remove config");
        fs::remove_file(hosts_path).expect("remove hosts");
    }

    #[test]
    fn named_http_services_resolve_paths_and_ipv6_and_preserve_tls_hostnames() {
        let hosts =
            AHashMap::from_iter([("service".to_string(), "2001:db8::9".parse().expect("IPv6"))]);
        for (url, expected) in [
            ("http://service:8090/base", "http://[2001:db8::9]:8090/base"),
            ("https://service/base", "https://service/base"),
            ("https://external/base", "https://external/base"),
            ("invalid", "invalid"),
        ] {
            assert_eq!(resolve_named_http_url(url, &hosts), expected);
        }
    }
}
