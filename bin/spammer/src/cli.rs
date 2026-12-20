//! CLI definition.

use std::path::PathBuf;

#[derive(Debug, clap::Parser)]
#[command(name = "constantinople-spammer")]
pub struct Cli {
    /// Path to the spammer config YAML (required for deployer mode, optional for local).
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Path to the deployer-generated hosts file.
    #[arg(long)]
    pub hosts: Option<PathBuf>,

    /// Port for the Prometheus metrics endpoint.
    ///
    /// Defaults to the deployer's scrape port when running with `--hosts`
    /// (a dedicated instance); otherwise metrics are served only when a
    /// port is given, so ad-hoc runs cannot collide with co-located
    /// validators' metrics ports.
    #[arg(long)]
    pub metrics_port: Option<u16>,

    /// Relayer base URL for transaction submission.
    #[arg(long)]
    pub relayer_url: Option<String>,

    /// Independent target-leader streams to run in relayer mode.
    #[arg(long, default_value_t = 1)]
    pub relayer_submitters: usize,

    /// Fully signed local batches to keep ready per submitter.
    #[arg(long, default_value_t = crate::config::DEFAULT_PRESIGNED_BATCHES)]
    pub presigned_batches: usize,

    /// Hex-encoded primary validator keys used as exact relayer targets.
    #[arg(long, value_delimiter = ',')]
    pub relayer_targets: Vec<String>,

    /// How transactions are authenticated: by signatures, or by tags under
    /// keys shared with the validators.
    #[arg(long, value_enum)]
    pub mode: Option<crate::config::Mode>,

    /// Hex-encoded X25519 keys of the primary validators, in the order of
    /// `--relayer-targets`. Required with `--mode macs` and
    /// `--mode local-macs`, where `--relayer-targets` must list every
    /// primary validator.
    #[arg(long, value_delimiter = ',')]
    pub tag_keys: Vec<String>,

    /// Base URLs at which the primary validators take enrollments, in the
    /// order of `--relayer-targets`. Required with `--mode local-macs`.
    #[arg(long, value_delimiter = ',')]
    pub enrollment_urls: Vec<String>,

    /// Number of spam accounts per relayer submitter.
    #[arg(long, default_value_t = 10)]
    pub accounts: u32,

    /// Value to transfer per transaction (must be > 0 and <= 100).
    #[arg(long, default_value_t = 1)]
    pub value: u64,

    /// Seed offset for reproducible batch jitter. Wallet keys are always fresh.
    #[arg(long)]
    pub seed_offset: Option<u64>,

    /// Number of rayon threads for parallel signing.
    #[arg(long, default_value_t = crate::config::DEFAULT_RAYON_THREADS)]
    pub rayon_threads: usize,

    /// Fractional account-count jitter per submitted batch.
    ///
    /// `0.2` submits `accounts + rand(0..=floor(accounts * 0.2))` txs per
    /// batch. Must be in `0..=1`.
    #[arg(long, default_value_t = 0.0, value_parser = parse_accounts_jitter)]
    pub accounts_jitter: f64,
}

fn parse_accounts_jitter(value: &str) -> Result<f64, String> {
    let parsed = value
        .parse::<f64>()
        .map_err(|error| format!("invalid jitter: {error}"))?;
    if !(0.0..=1.0).contains(&parsed) {
        return Err("jitter must be between 0 and 1".to_string());
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;
    use std::path::PathBuf;

    #[test]
    fn parses_relayer_invocation() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
        ])
        .expect("relayer invocation should parse");

        assert_eq!(cli.relayer_url, Some("http://127.0.0.1:8084".to_string()));
        assert_eq!(cli.relayer_submitters, 1);
        assert_eq!(
            cli.presigned_batches,
            crate::config::DEFAULT_PRESIGNED_BATCHES
        );
        assert!(cli.relayer_targets.is_empty());
        assert!(cli.hosts.is_none());
        assert!(cli.seed_offset.is_none());
    }

    #[test]
    fn parses_deterministic_seed_offset() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
            "--seed-offset",
            "2000",
        ])
        .expect("relayer invocation should parse");

        assert_eq!(cli.seed_offset, Some(2000));
    }

    #[test]
    fn parses_presigned_batches() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
            "--presigned-batches",
            "32",
        ])
        .expect("relayer invocation should parse");

        assert_eq!(cli.presigned_batches, 32);
    }

    #[test]
    fn parses_relayer_submitters() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
            "--relayer-submitters",
            "4",
        ])
        .expect("relayer invocation should parse");

        assert_eq!(cli.relayer_submitters, 4);
    }

    #[test]
    fn parses_relayer_targets() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
            "--relayer-targets",
            "aa,bb",
        ])
        .expect("relayer invocation should parse");

        assert_eq!(cli.relayer_targets, vec!["aa", "bb"]);
    }

    #[test]
    fn parses_mode_and_tag_keys() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
        ])
        .expect("relayer invocation should parse");
        assert_eq!(
            cli.mode.unwrap_or_default(),
            crate::config::Mode::Signatures
        );
        assert!(cli.tag_keys.is_empty());

        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
            "--mode",
            "macs",
            "--relayer-targets",
            "aa,bb",
            "--tag-keys",
            "cc,dd",
        ])
        .expect("relayer invocation should parse");
        assert_eq!(cli.mode, Some(crate::config::Mode::Macs));
        assert_eq!(cli.tag_keys, vec!["cc", "dd"]);
        assert!(cli.enrollment_urls.is_empty());
    }

    #[test]
    fn parses_local_macs_and_enrollment_urls() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
            "--mode",
            "local-macs",
            "--relayer-targets",
            "aa,bb",
            "--tag-keys",
            "cc,dd",
            "--enrollment-urls",
            "http://127.0.0.1:8080,http://127.0.0.1:8081",
        ])
        .expect("relayer invocation should parse");
        assert_eq!(cli.mode, Some(crate::config::Mode::LocalMacs));
        assert_eq!(
            cli.enrollment_urls,
            vec!["http://127.0.0.1:8080", "http://127.0.0.1:8081"]
        );
    }

    #[test]
    fn parses_fractional_accounts_jitter() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
            "--accounts-jitter",
            "0.25",
        ])
        .expect("relayer invocation should parse");

        assert_eq!(cli.accounts_jitter, 0.25);
    }

    #[test]
    fn rejects_accounts_jitter_above_one() {
        let error = Cli::try_parse_from([
            "constantinople-spammer",
            "--relayer-url",
            "http://127.0.0.1:8084",
            "--accounts-jitter",
            "1.1",
        ])
        .expect_err("jitter above one should fail");

        assert!(error.to_string().contains("invalid value"));
    }

    #[test]
    fn parses_deployer_invocation() {
        let cli = Cli::try_parse_from([
            "constantinople-spammer",
            "--config",
            "spammer.yaml",
            "--hosts",
            "hosts.yaml",
        ])
        .expect("deployer invocation should parse");

        assert_eq!(cli.config, Some(PathBuf::from("spammer.yaml")));
        assert_eq!(cli.hosts, Some(PathBuf::from("hosts.yaml")));
        assert!(cli.relayer_url.is_none());
    }

    #[test]
    fn parses_config_only_for_deployer_mode() {
        let result = Cli::try_parse_from(["constantinople-spammer"]);
        assert!(result.is_ok());
    }
}
