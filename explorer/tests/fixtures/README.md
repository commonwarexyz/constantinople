# Native explorer fixtures

The explorer tests read three native exports: `proofBundle.json`,
`transactionActivityProof.json`, and `blockFeed.json`. Set
`EXPLORER_FIXTURE_DIR` to an absolute directory containing those exact names to
verify a freshly generated set:

```sh
EXPLORER_FIXTURE_DIR=/absolute/path/to/fixtures just explorer-test
```

An override is strict: missing or malformed files fail, as do proof fixtures
without `writeHeight`, current account update operations, participant indices, the
oldest/exhausted account bundles, the default account balance, or the complete 48-byte history
values. The override never falls back to
the checked-in files.

The checked-in fixtures carry WOTS+C certificates, 216-byte accounts and
48-byte transaction-history values. `blockFeed.json` also includes
finalizations at heights 255, 256, 511 and 512 for browser catch-up tests.

`just explorer-fixtures <dir>` exports all three from this checkout's indexer tests,
the same way CI does before it runs the explorer tests:

```sh
just explorer-fixtures /absolute/path/to/fixtures
```

It runs `publisher_bundles_cover_descendants_empty_blocks_and_fixed_account_pages`,
`historical_transactions_below_inactivity_floor_remain_available`, and
`bootstrap_and_resume_ignore_sql_counts_and_preserve_advancing_floors` with
`EXPLORER_FIXTURE_PATH`, `EXPLORER_ACTIVITY_FIXTURE_PATH`, and
`EXPLORER_FEED_FIXTURE_PATH` pointing into the directory.

`proofBundle.json` preserves real publisher/indexer certificates, headers, proofs,
and signed transaction bodies. It also carries the chain's `defaultAccountBalance` as a decimal
string, which the wallet shows for an account with no stored state. A test asserts the explorer's
constant against it. Each account update has `location`, `proof`, and
`writeHeight`, plus the `encodedOperation` its proof authenticates: the account's
active fixed unordered update at the certified root. Transaction rows carry decimal-string `senderIndex` and
`recipientIndex` values; the proof commits to the transaction digest followed by
those two big-endian u64 indices. Account values start with balance, transaction count and generation as three
big-endian u64 values, followed by the label, recovery key and eight slot heads.
Each head has a big-endian u32 step followed by a 16-byte public key.

The native account fixture has count 58. Its first page contains the self-transfer
once, with equal participant indices and the sent role. Participant-based filters
include that same row once in both sent and received views. `accountNext` continues
at exclusive index 8, `accountOldest` starts at 3, and `accountExhausted` starts
at 0. Cursors are eight-byte big-endian exclusive indices.
Continuation requests retain the first page's certified height/digest, account
location and authenticated transaction count.

`transactionActivityProof.json` contains a BLAKE3 MMR multiproof generated from
native transaction-history operations. Every `operations[].value` is the full
48-byte encoded history entry, including both indices. The browser verifies
those values directly and never reconstructs the proof from digest-only legacy
fixtures. `blockFeed.json` carries certified header chains; feed tests derive
expected block digests by independently hashing the raw headers rather than
pinning roots that change with the history format.

`codedMacFeed.json` is always read from the checked-in files, because the
indexer export does not produce it. It holds a four-member coded MAC genesis
checkpoint and finalizations at heights 255, 256, 511 and 512, signed in the
namespace named by its `namespace` field. The headers are synthetic and bound
to their signed commitments; the block bodies do not exist. Regenerate it
with `just coded-mac-fixture explorer/tests/fixtures` whenever
`CODED_MAC_NAMESPACE` changes. The exporter verifies every certificate against
the expected checkpoint and checks rejection in the default domain.

The native account tests run the application-specific fixed account WASM verifier;
they reject changed request keys, another account's operation, root replay,
malformed proofs and missing or truncated operations.
