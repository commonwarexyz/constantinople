# Comparing WOTS+C, short tags and local admission

The [measured results](RESULTS.md) cover 22 three-minute windows on 50
voters. They include both leader schedules, the load sweep, proposer and
voter egress, and the admission timings behind the local MAC results.

The [pre-screening experiment](PRESCREEN.md) isolates the cost of the
local MAC proposer screen under each schedule. It uses a finite list of
exact requests and reports preparation time and traffic separately.

The control is `95feeac` on `pq-stable-leader`. Run it independently of
the two MAC modes. All three use Simplex with WOTS+C votes and the same
50 primary validators. Simplex needs 34 votes. The two MAC workloads also
require 41 signed reports per authorization decision, so they
assume at most nine faulty primaries. The control tolerates 16.

The [published measurements](../../PERFORMANCE.md#post-quantum-transfers-on-50-us-validators)
used an earlier payment encoding and dependency revisions. Remeasure the
control in the same experiment. On this revision, a steady WOTS+C payment
occupies 412 bytes including framing. A MAC payment occupies 82 bytes.
Record the transport and revision for each point.

| Transport | Common payment bytes | Approval unit |
| --- | --- | --- |
| Direct, `19038d7` | 49 direct copies plus coded proposal | Client batch with an in-block certificate |
| Seven forwarders, `d2eea18` | 7 direct copies, 42 forwarded, then coded proposal | Same |
| Tuned, `878db36` | Same seven forwarders | Same, with local verification reuse and admission changes |
| `--coded-macs` | One erasure-coded proposal | One quorum per MAC mode per block |

Measure the stable leader's total outbound bytes per applied payment and
the mean per voting validator separately. The rotating voters share both
roles. For rotating runs use the explicit proposer transport counters to
isolate the cost of sending requests or columns. Keep those application
payload bytes distinct from interface totals, which include framing,
retransmission, gossip and consensus traffic.

For relayed batches, `mac_unpaired_drops_total` counts discarded request
parts at individual voters. A payment can still reach its 41 reports.
New builds split this total into `mac_unpaired_expired_total`,
`mac_unpaired_slots_full_total` and `mac_unpaired_bytes_full_total`. The
entry limit takes precedence when both limits apply. Earlier binaries
expose only the total, so their samples cannot distinguish these causes.

## Matched builds

Run these commands from the repository root. The build recipe extracts each
revision to a fresh directory, applies the same measurement patch and records
the commit, compiler, flags and binary hashes. The default CPU is AMD Zen 5.
Use the optional third argument `native` for local testing on another CPU.
Extraction uses fresh timestamps so switching to an older commit also
invalidates local crates. With `flock`, recipes sharing `CARGO_TARGET_DIR`
serialize extraction, compilation and executable capture. Otherwise each
build uses its own target directory. Use a dedicated benchmark target to
keep other Cargo invocations separate.

```sh
just -f benchmarks/mac/justfile build 95feeac target/control
just -f benchmarks/mac/justfile build HEAD target/mac
just -f benchmarks/mac/justfile test
```

The patch restores the performance run's 27,000-height epoch and 65,536 vote
slots. It also records one line per applied block in `applied.csv` in each
validator's working directory. Give every process a fresh working directory.
The callback runs after the state and history changes have been applied.
It precedes the storage sync and Marshal acknowledgement. Each row contains
the application time in Unix microseconds, height, epoch, view, header time
in Unix milliseconds, applied row count, encoded block bytes, block digest
and leader identity. The generated workloads contain payments only.

On the fleet, set `CONSTANTINOPLE_BENCHMARK_BARRIER=1` on all 51 committee
processes. The patch starts their peer networks and waits before calling
`engine.start`. After all 51 report 50 peer connections each, create an
empty `benchmark.start` in every process's working directory at the same
scheduled instant. The wait times out after 15 minutes. Use a new directory
for each run. This keeps empty blocks from consuming the voting epoch while
peer connections are still forming. The default build preserves the network
timers. For repeated cold starts, the optional fourth build argument
`fast` enables `peering.patch` on barrier-controlled remote deployments.
It sets the retry cooldown to 10 seconds and dial spacing to 250 ms. Record
the profile on every comparison. Both timers govern connection attempts.
Every measurement requires all 51 nodes to have all 50 peers.

The separate admission experiment uses the fifth build argument `wide`
and sets `ingress_permits: 8` in all validator YAMLs. It keeps 20 ingress
threads, increases the local journal queue from 8 to 16 batches, and
keeps the limit of 8 batches per durability barrier. Report this point
separately from the matched five-permit, eight-slot control.

For the historical experiment, apply `wide` to `878db36`. Current
validators expose the same settings directly in [validator YAML](../../bin/deploy/README.md).
Use `ingress_permits: 8` and `local_mac_admission_slots: 16` with the same
20 ingress threads. The historical patch is unnecessary on current builds.

## Fleet and load

Use 25 voting validators in Northern Virginia and 25 in Oregon. Put a
nonvoting relayer and the load generator in Virginia. Use `c8a.16xlarge` for
the validators and relayer and `c8a.24xlarge` for the generator. Use default
bandwidth weighting. On each committee host use 480 GiB gp3 with 14,000 IOPS
and 2,000 MiB/s, six runtime workers, 38 Rayon threads, a 4 GiB state cache
and a 2 GiB history cache. Set `ingress_rayon_threads` to 20 and
`ingress_permits` to 5 in each node's YAML. Leave tracing, indexers,
Explorer and Store off.

Generate a fresh chain per point using that revision's deploy binary and
the [remote generator](../../bin/deploy/README.md). Start the spammer separately
after all nodes connect and apply blocks. Use the default signatures workload
on the control. Select `--spammer-mode macs` or `--spammer-mode local-macs`
on the integrated build. Provision all 50 issuers and use the generated
roster order and URLs. Never reuse MAC keys after discarding the journals.
To measure single distribution, pass `--coded-macs` at generation and
check `mac_coded_approved_total` on every primary. Flag any fallback to
pre-proposal collection. Compare the stable setting with one optimistic
view using the same offered work and record the distribution of concurrent
report groups in `mac_coded_concurrency`.

| Setting | Stable | Rotating |
| --- | --- | --- |
| Leader term in views | 1,000,000 | 1 |
| Optimistic views | 16 | Unused |
| Mempool proposal priority | On | Off |
| Skip final refill | On | Off |
| Leader assignment | Match the actual leader's region across runs | Pin streams cyclically to the full roster |

Use an 8,000,000-byte proposal cap and a 512 MiB pool. The generator uses
88 Rayon threads, two presigned batches per stream, transfer value 1, seed
offset 74123 and uniform positive jitter up to 10%. The stable reference
load is 180 streams of 1,550 accounts. For balanced rotating points use
multiples of 50 streams. Sweep both concurrent streams and accounts per
stream. Each stream waits for its terminal result before releasing another
batch. At a fixed ring size, matching the stream count fixes the nominal
outstanding work. The arrival rate depends on confirmation time. Count
local enrollment separately.

## Window and cross-checks

Require progress from all 51 committee hosts and 50 connected peers on each.
Warm the eight WOTS+C slots and the MAC shared-key caches before measuring.
Require at least 30 seconds of loaded progress and enough time to finish
below height 21,600, before the epoch starts pacing. Use a fixed 180-second
window starting on a UTC ten-second boundary. Include empty blocks and
pauses. Check that every voter notarizes and finalizes in each 30-second
interval. Record retries, timeouts, filtered and dropped payments, submission
errors, the stable leader's region and egress, and application lag.

Copy the 50 voters' logs to `0.csv` through `49.csv` in roster order and the
relayer's log to `relayer.csv`. Keep the rows on either side of the window so
the same heights are available from every observer. Use the first Virginia
voter in roster order as the reference. The reducer checks all 51 copies
and uses the half-open interval of reference application times.

```sh
python3 benchmarks/mac/applied.py "$LOGS" --start "$UNIX_SECONDS" \
  --reference "$VIRGINIA_ORDINAL" --schedule stable
```

Header-to-application latency begins after proposal execution. It excludes
client queueing, enrollment and pre-proposal collection. Coded report
collection falls inside this interval. Keep this latency separate from
the client's time to confirmation. Block percentiles include empty blocks.
The payment-weighted means weight each height by its applied payment count
and separately track the mean voter, slowest voter and relayer.
