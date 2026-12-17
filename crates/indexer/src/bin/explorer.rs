//! Store-backed explorer queries and fixed-relayer transaction submission.

use commonware_allocator::mimalloc::{Config, MiMalloc, Purge, Reserve};
use constantinople_indexer::{
    adapter::{self, Profile},
    explorer,
};
use std::time::Duration;

#[global_allocator]
static ALLOC: MiMalloc = MiMalloc::new(Config {
    purge: Purge::After(Duration::from_secs(10)),
    reserve: Some(Reserve::pinned(2 << 30)),
    ..Config::DEFAULT
});

const PROFILE: Profile = Profile {
    name: "explorer-indexer",
    about: "Verified explorer API and transaction submission",
    default_port: 8092,
};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    adapter::main(PROFILE, explorer::router_with_page_reads).await
}
