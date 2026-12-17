//! Constantinople validator binary.

mod cli;
mod config;
mod evidence;
mod indexer;
mod relayer;
mod run;
mod state_reader;

use clap::Parser;
use commonware_allocator::bcmalloc::{Bcmalloc as Mailloc, Config};

/// Keep pages available across blocks by purging only above 16 GiB.
#[global_allocator]
static ALLOC: Mailloc = Mailloc::with_config(Config::new().pin(16 << 30));

fn main() {
    let cli = cli::Cli::parse();
    if let Some(hosts) = cli.hosts {
        run::run_deployer(hosts, cli.config);
        return;
    }

    run::run_local(
        cli.peers.expect("clap should require --peers or --hosts"),
        cli.config,
    );
}
