# constantinople / explorer

A React + Vite app for finalized blocks, accounts, and wallet transactions.
The browser authenticates displayed blocks, transaction results, and account state using finalization certificates and QMDB proofs.

## How the browser follows epochs

The trusted deployment supplies the genesis checkpoint in
`VITE_SIMPLEX_VERIFICATION_MATERIAL`. A checkpoint is the big-endian epoch
number (8 bytes), BLAKE3 super root (32 bytes) and voter count (4 bytes).

```text
genesis root  -->  quorum proof at height 255  -->  epoch 1 root
epoch 1 root  -->  quorum proof at height 511  -->  epoch 2 root
epoch 2 root  -->  quorum proof at height 512  -->  verified block
```

The browser checks each signer path and WOTS+C vote, the signed coding
commitment and the BLAKE3 digest of the complete header. Only a signed
boundary can introduce a successor root. The latest authenticated checkpoint
is kept for 30 days in a cookie scoped to this genesis. A reload in the
same epoch needs no committee request. A resumed block stream stops at
each signed boundary before sending blocks from the next epoch. A browser
that opens at the chain tip fetches any missing boundaries from
`GetEpochHandoffs` in pages of up to seven. The feed and a page share
overlapping requests from the same checkpoint. Each verifies its own target.
A historical receipt may need handoffs from genesis when the cookie covers
a newer epoch. Treat the application origin and checkpoint cookie as trusted.

### Coded MAC deployments

Validators started with `--coded-macs` vote in a separate signing domain. A
checkpoint does not say which domain it belongs to, so a coded MAC build also
sets `VITE_SIMPLEX_CONSENSUS_DOMAIN=coded-mac` next to its checkpoint:

```sh
VITE_SIMPLEX_VERIFICATION_MATERIAL=$SIMPLEX_VERIFICATION_MATERIAL \
VITE_SIMPLEX_CONSENSUS_DOMAIN=coded-mac \
npm --prefix explorer run build
```

The browser then verifies every finalization and every handoff with
`verify_coded_mac_finalization`. It never reads the domain from the indexer
and never retries a rejected proof in the other domain. A build without the
setting, or with `consensus`, keeps the default verifier and the existing
cookies, wallets and histories. Any other value stops the app at load.

The domain is part of every cache key. The checkpoint cookie is named
`constantinople-coded-mac-<genesis>`. Local transaction and account histories,
saved receipts and the wallet vault are keyed by `coded-mac:<genesis>`.
Coded MAC wallets derive their keys and recovery codes under their own label,
so a recovery code works only in the domain that created it. Two separate
vaults can then never sign with the same one-time slot. Builds for the two
domains from the same genesis checkpoint never share client state.

## Wallet access and recovery

The wallet requires a secure origin (HTTPS or localhost), strict IndexedDB
writes, and a passkey that supports user verification and the PRF extension.
Choose Google Password Manager in Chrome or another compatible passkey
provider. A hardware security key is optional. The browser accepts ES256,
EdDSA or RSA for local passkeys. The passkey's PRF supplies an AES-256-GCM
key. The wallet sends no WebAuthn signature to the server. Only WOTS+C
signs payments and resets.
The account address is scoped to the network's genesis checkpoint.

Save the recovery code offline. It grants full control of the wallet. Never
use two independent browser profiles for the same code or roll back browser
storage. Strict durability cannot prevent deletion or profile restoration.
Multiple tabs sharing the same origin and storage can sign concurrently.

```text
verified slot 3 at step 0
   -> commit encrypted reservation for step 1
   -> sign payment with key 3
   -> commit exact signed payment
   -> submit
   -> verify step 1 before signing with key 11
```

The wallet picks uniformly at random among the ready slots. It can send
up to eight payments before receiving any confirmations. Amber marks a slot in use. A green check marks the last
slot once the browser verifies its new key. A dropped payment can be
resent byte for byte. Losing a reservation before its signed bytes are
saved leaves that slot unavailable until recovery. Locking or reloading
requires a fresh passkey assertion.

To recover, retire the old profile, enter the offline code and create a
new passkey. The maintenance key signs one deterministic reset per generation.
The reset invalidates every outstanding payment from the old generation.
Already settled transfers remain in the account history.

The recovery batch includes a one-unit self-transfer from a fresh disposable
wallet. The browser verifies that the reset landed no earlier than this marker,
then checks the new label, recovery key and all eight unused payment keys. An old proof
of a previously used generation cannot authorize signing. Interrupted recovery
resumes with the saved batch on the next sign-in.

## What it does

The browser uses one `explorer-indexer` origin through the generated ConnectRPC
`ExplorerService` client for block updates, proof bundles, search, and transaction
submission. `WatchBlocks` streams a finalization certificate and the ancestor
headers it covers. The browser verifies the certificate and every parent link
before publishing a batch of block rows. It retains the last verified height and
digest across reconnects, preserving blocks that share one publication sequence.
A row identifies either its own certificate or the finalized descendant that
authenticates it.

The block list and scrolling histogram use transaction counts and proposal
timestamps derived from authenticated headers. The histogram fits the available
width and scales to the peak count in the visible window. Throughput is a local
observation of verified transactions received over time.

Account and wallet certificate cells compare the certified block timestamp
with the browser clock once per second. The age reads `<n>s ago`, `<n>m ago`
or `10s ahead`; only its color changes, turning red after 60 seconds without a
recent timestamp, or amber for a clock mismatch when the timestamp is more than
5 seconds ahead. These are local display thresholds, not consensus rules or
proof that the browser has the globally latest block. Receiving old blocks does
not reset their age. Valid proof indicators stay green even when their
timestamps are old. The homepage block log shows each block's timestamp instead.

When the signed-in account submits a transaction, the explorer treats the
relayer's reply as a delivery report and verifies inclusion before showing
finality. A report may carry transaction evidence in the shape `GetTransaction`
serves. The explorer verifies it with the same certificate and proof checks, so
the row can show finality before the indexer has published the block. Evidence
that is absent or fails verification leaves the row waiting for the indexer.
The encrypted journal keeps the slot reserved while the explorer reconciles
an ambiguous delivery by digest. Only a verified successor makes that slot
available again. Submission history survives reloads and is scoped to the
network, wallet and generation. A missing index entry or activity in another
slot cannot prove rejection.

The wallet keeps verified receipt bytes up to 64 KiB each in tab storage,
separate from signing keys and slot reservations. On reload it verifies
each receipt again, fetching missing or invalid proofs by digest. Settled
transactions covered by the current balance need no extra balance request.
Clearing settled rows removes their cached receipts.

Each account or block page gets one proof bundle from `explorer-indexer`.
A page with activity includes signed transaction bodies and one multiproof.
The browser starts the transaction verifier while loading a page or submitting
a transfer. The block feed and balance-only reads skip that download.
The browser verifies the certificate and proofs locally, recomputes transaction digests,
and derives sender, recipient, value, generation and position from their authenticated bodies.
Each transaction proof authenticates its body digest and both participants'
history indices. Account rows show the requested account's authenticated index;
indexer-reported block positions are not displayed. Block and single-transaction
views authenticate the transaction's exact inclusion height and index.
Submission history shows finality only after the transaction body, membership
proof, and owning block all agree; verification timings are local observations.

Bindings are generated from `crates/indexer/proto/constantinople/explorer/v1/explorer.proto`
with `just explorer-generate`. Unary responses and each
stream message are bounded before decoding. Submissions have a twelve-second
deadline, are sent once without redirects or retries, and preserve uncertain
delivery when the transport fails.

An account page selects a published, certified snapshot and retains its height,
digest, account operation location, and transaction count while paging through
fifty transactions at a time. Refreshing selects a new one. Wallet
balance requests omit activity. A returned account update proves active membership
under the snapshot's current unordered state root. Authenticated ancestor headers identify the
block that appended that account operation. The account's count fixes each
page's exact descending index interval and continuation cursor; omitted,
repeated, reordered, or foreign transactions fail verification. Pages always show
the complete interval; a sent-only or received-only page could not prove it omitted
nothing. Self-transfers occupy one history entry.

The browser verifies account inclusion with the native fixed account verifier.
Each proof binds the requested key and the exact state root and operation tip
from the certificate. The state database has no absence proofs. The indexer
reports an account without an update as not found, which is not authenticated.
The account page then shows the address and a plain `account not found` line.
On first lookup the wallet labels the default 100 demo units as a new account
and shows no certificate or proof. A later miss cannot replace a verified
balance. At zero, copy the address to receive funds, then refresh to see the
new proof and send again. The certificate cell's age counts up from the certified
timestamp: red after 60 seconds, amber for a browser clock mismatch. A recent timestamp
provides an as-of observation, not a guarantee of the globally newest head.
The wallet rechecks saved proofs after each reload.

Clicking a homepage block opens its transactions in pages of 50. A block can be
covered by a later finalization certificate. The response carries the intervening
headers, and the browser verifies their hashes and heights back to the requested
block and its parent. Their transaction boundaries identify the block's own
appends. Each returned location must fill the requested interval and verify
against the covering certificate's transaction root. This also authenticates
empty blocks. Transaction reconciliation uses the same ancestry and membership
checks to establish the exact inclusion height.

The server selects a target covered by both publication and a certificate.
Related Store reads use its sequence as a minimum visibility floor, and the
certificate's digest, roots, and tips identify the snapshot. Temporary gaps in
publication remain retryable. Combined responses are bounded to 8 MiB and 4096
ancestry headers. Requests exceeding the supported ancestry length return a
terminal error.

The header search field accepts an account address or transaction hash. A match
opens its page directly. Search is a navigation hint: the destination verifies
its certificate and proofs before showing authenticated details. Transaction
pages display the sender, recipient, value, signing position and exact block position from
the verified transaction body and inclusion proof.

## Configuration

| Env var | Default | Notes |
| ------- | ------- | ----- |
| `VITE_INDEXER_URL` | `http://127.0.0.1:8092` | The `explorer-indexer` origin for all application requests. |
| `VITE_SIMPLEX_VERIFICATION_MATERIAL` | empty | Hex-encoded Simplex committee verification material. Required for the block feed and all proof verification. |
| `VITE_SIMPLEX_CONSENSUS_DOMAIN` | empty | `coded-mac` for a `--coded-macs` deployment. Empty or `consensus` keeps the default domain. Any other value fails closed. |

The indexer enables cross-origin requests for the local Vite development server.
Store credentials stay on the server. The browser runs QMDB and Simplex proof
verification locally in WebAssembly.

## Local development

```sh
just explorer-install
cd explorer
npm run dev
```

The explorer uses the Node.js major version in [`.nvmrc`](.nvmrc).

`just explorer-install` checks out the Exoware revision pinned in
[`Cargo.toml`](../Cargo.toml), builds its SDK and QMDB verifier in `.exoware/`
and installs the locked npm dependencies. The checked-in
[`constantinople-account-proof`](../crates/account-proof/README.md) WebAssembly
module verifies consensus, headers, transfers and account updates.

Building the verifiers needs `git`, `wasm-pack`, the Rust
`wasm32-unknown-unknown` target, and a C compiler that targets wasm32. On macOS,
put Homebrew LLVM first on `PATH` (`export PATH=/opt/homebrew/opt/llvm/bin:$PATH`)
because Apple's clang has no wasm32 target. The script installs the matching
`wasm-bindgen` CLI into `.exoware/bin` when `PATH` lacks it.

The dev server defaults to <http://localhost:5173>. To get live data,
point a secondary validator at the simulator and start the spammer:

```sh
cargo run --release -p constantinople-deploy -- generate \
    --validators 4 --indexer --relayer --output-dir local --spammer \
    local
mprocs ...   # the deploy job prints the full mprocs invocation
```

`--indexer` appends the shared Store (`chain-indexer`), the application server
(`explorer-indexer`), and this development server to the printed mprocs command
list (see [`bin/deploy/src/local.rs`](../bin/deploy/src/local.rs)). The application
server forwards submissions to the relayer, or to a validator when no relayer
is configured by the local deployer.

## Verification

Run from the repository root:

```sh
just explorer-test
just explorer-build
```

Native fixture exports can be tested without copying them into this checkout:

```sh
just explorer-fixtures /tmp/explorer-fixtures
EXPLORER_FIXTURE_DIR=/tmp/explorer-fixtures just explorer-test
```

`just explorer-fixtures` exports `proofBundle.json`, `blockFeed.json`, and
`transactionActivityProof.json` from the indexer tests of this checkout. CI runs
the same commands on every pull request and push to `main`. The fixtures use 216-byte account values and 48-byte transaction-history values.
The tests identify incompatible older fixtures and report the affected crypto
checks as skipped; an explicitly supplied directory must use the matching format.

The build outputs a static bundle to `explorer/dist/`. The Explorer tests run
separately from the Rust workspace's `just test` recipe.

## Styling

The explorer's terminal appearance draws from
[SRCL / www-sacred](https://github.com/internet-development/www-sacred).
[`STYLE_GUIDE.md`](STYLE_GUIDE.md) defines the typography, spacing, controls,
and component rules. [`src/styles.css`](src/styles.css) implements those rules
with shared tokens.
