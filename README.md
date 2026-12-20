<h1 align="center">
  <img src="./assets/banner.png" alt="Constantinople" width="35%" align="center">
</h1>

<h4 align="center">
    A high-throughput blockchain built on <a href="https://commonware.xyz"><code>commonware</code></a> primitives.
</h4>

<p align="center">
  <a href="https://github.com/commonwarexyz/constantinople/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/commonwarexyz/constantinople/tests.yml?style=flat&labelColor=1C2C2E&label=ci&color=BEC5C9&logo=GitHub%20Actions&logoColor=BEC5C9" alt="CI"></a>
  <a href="https://app.codecov.io/gh/commonwarexyz/constantinople"><img src="https://img.shields.io/codecov/c/gh/commonwarexyz/constantinople?style=flat&labelColor=1C2C2E&logo=Codecov&color=BEC5C9&logoColor=BEC5C9" alt="Codecov"></a>
  <img src="https://img.shields.io/badge/License-MIT%20&%20Apache%202.0-d1d1f6.svg?style=flat&labelColor=1C2C2E&color=BEC5C9&logo=googledocs&label=license&logoColor=BEC5C9" alt="License">
  <a href="https://commonware.xyz"><img src="https://img.shields.io/badge/Commonware-854a15?style=flat&labelColor=1C2C2E&color=BEC5C9&logo=asterisk&logoColor=BEC5C9" alt="commonware"></a>
  <a href="https://deepwiki.com/commonwarexyz/constantinople"><img src="https://deepwiki.com/badge.svg" alt="deepwiki"></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#packages">Packages</a> •
  <a href="#demo">Demo</a> •
  <a href="#deployment">Deployment</a> •
  <a href="#contributing">Contributing</a> •
  <a href="#license">License</a>
</p>

## Overview

Constantinople is a high-throughput account-model blockchain example built on top of [`commonware`] primitives.

| Primitive                                                                                                    | Role                                                     |
|--------------------------------------------------------------------------------------------------------------|----------------------------------------------------------|
| [`commonware-consensus`](https://github.com/commonwarexyz/monorepo/tree/main/commonware-consensus) (simplex) | WOTS+C votes with signed epoch transitions |
| [`commonware-consensus`](https://github.com/commonwarexyz/monorepo/tree/main/commonware-consensus) (marshal) | Erasure-coded broadcast and backfill of finalized blocks |
| [`commonware-storage`](https://github.com/commonwarexyz/monorepo/tree/main/commonware-storage) (QMDB)        | Merkleized key-value database for state and transactions |
| [`commonware-glue`](https://github.com/commonwarexyz/monorepo/tree/main/commonware-glue) (stateful)          | Speculative state management and sync                    |
| [`commonware-p2p`](https://github.com/commonwarexyz/monorepo/tree/main/commonware-p2p) (lookup)              | SLH-DSA peer identities and WOTS+C streams     |

Every protocol digest uses BLAKE3, including the hash of the encoded block
header, erasure-coding commitments, QMDB roots and transfer digests. The
[explorer](./explorer/README.md) checks a quorum of WOTS+C signatures against
one trusted super root. Each epoch ends with a signed commitment to the next
root. Each wallet has eight independent payment slots. A payment replaces
one slot's WOTS+C key. The maintenance key can reset all eight slots without
moving funds. The [wallet guide](explorer/README.md#wallet-access-and-recovery)
covers passkey sign-in and offline recovery.

Wallet payments and consensus votes use WOTS+C W256. Peer streams use
W256Balanced. See [wallet authorization](crates/primitives/README.md#wallet-authorization)
for the signed fields and sizes.

Start a new network with fresh keys, empty storage directories and new wallets.
Wallet scheme `03` uses a 216-byte account and a distinct signing namespace
and key derivation. Older accounts, wallet codes, transaction bytes and
indexer tables are incompatible. Keep their storage separate.

### MAC experiments

WOTS+C remains the default for payments and consensus. A 50-primary deployment
can also enable [short tags and local admission](crates/auth/README.md).
The proposer collects 41 signed reports before it proposes the batch. This
keeps immediate settlement and the stable leader's optimistic pipeline.
The MAC modes use X25519 and tolerate up to nine faulty primaries. See
[deployment and workload settings](bin/deploy/README.md#mac-experiments)
and the [matched benchmark procedure](benchmarks/mac/README.md).

## Packages

| Package                                               | Description                                                       |
|-------------------------------------------------------|-------------------------------------------------------------------|
| [`constantinople-auth`](./crates/auth/README.md) | Authenticates MAC batches and stores first decisions. |
| [`constantinople-indexer`](./crates/indexer/README.md) | Publishes finalized block artifacts and SQL metadata to exoware.  |
| [`constantinople-explorer`](./explorer/README.md)      | Browses blocks, accounts, and transactions with local proof verification.        |

## Demo

Generate a local four-validator network with the indexer secondary, relayer,
spammer, explorer indexer, and explorer:

```sh
just explorer-install
cargo run --release --bin constantinople-deploy -- generate \
  --validators 4 --epochs 64 \
  --leader-term-length 1000000 --leader-optimistic-views 4 \
  --indexer \
  --relayer \
  --output-dir ./local \
  --spammer --spammer-accounts 32 --spammer-accounts-jitter 0.1 \
  local
```

The command prints an `mprocs` invocation that starts the generated local
network. See [`bin/deploy/README.md`](./bin/deploy/README.md) for port and
service details.

## Deployment

See [`deploy/README.md`](./bin/deploy/README.md).

See [`PERFORMANCE.md`](./PERFORMANCE.md) for the 50-validator US benchmark and earlier results.

## Contributing

See [`CONTRIBUTING.md`](./CONTRIBUTING.md).

## License

See [`LICENSE-MIT`](./LICENSE-MIT) & [`LICENSE-APACHE`](./LICENSE-APACHE).

<!-- Links -->

[`commonware`]: https://github.com/commonwarexyz/commonware
